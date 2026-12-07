"""Parsers for deterministic security tool outputs imported into an assessment.

Supported ``input_format`` values: ``sarif`` (2.1.0), ``cyclonedx`` (1.4 to 1.6
``vulnerabilities[]``), ``osv-scanner`` (JSON), ``gitleaks`` (JSON),
``trivy`` (JSON: vulnerabilities, misconfigurations and secrets),
``npm-audit`` (``npm audit --json``, ``auditReportVersion`` 2), ``semgrep``
(``semgrep --json``), ``dotnet-vulnerable``
(``dotnet list package --vulnerable --include-transitive --format json``) and
``checkov`` (``checkov -o json``).

Findings are normalized to the structured finding contract:
SCA results become ``vulnerable_component``, infrastructure-as-code results
``insecure_configuration``, and secret detections ``insecure_configuration``
with CWE-798. Tool provenance (rule id, component, version, advisory) is kept
under ``original``, together with the severity label exactly as the tool
reported it (``severity_reported``) and a stable dedupe key (``stable_id``).
Severities are the tool's own: the importer only lower-cases them or maps a
SARIF level to a label; it never re-ranks a finding.

Secret values are never kept. ``sanitize_tool_raw`` removes every field that
can carry a matched secret (gitleaks ``Secret``/``Match``/``Line``, Trivy
``Match``/``Code``, SARIF snippets and, for secret scanners, messages and
fingerprints) before anything is parsed or stored, and any removed value that
still appears elsewhere is masked. Only locations and rule identifiers survive.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from .catalog import CWE_UNKNOWN, AsvsCatalog, cwe_status, extract_cwes, normalize_cwe
from .normalize import bounded_list, bounded_original, bounded_text, coerce_contract_finding
from .paths import display_relative_path

INPUT_FORMATS = (
    "sarif",
    "cyclonedx",
    "osv-scanner",
    "gitleaks",
    "trivy",
    "npm-audit",
    "semgrep",
    "dotnet-vulnerable",
    "checkov",
)
CATEGORIES = ("sca", "secrets", "iac", "sast", "container", "other")
DEFAULT_CATEGORY = {
    "cyclonedx": "sca",
    "osv-scanner": "sca",
    "gitleaks": "secrets",
    "npm-audit": "sca",
    "semgrep": "sast",
    "dotnet-vulnerable": "sca",
    "checkov": "iac",
}
MAX_RAW_BYTES = 10 * 1024 * 1024
MAX_FINDINGS_PER_RUN = 5000
REDACTED = "[REDACTED]"
SECRET_MESSAGE = "Secret detection result; message removed at import."
SECRET_CWE = "CWE-798"
DEPENDENCY_CWE = "CWE-1395"
_GHSA_RE = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.IGNORECASE)
_SEVERITY_ORDER = ("critical", "high", "medium", "moderate", "low", "info", "informational", "none", "unknown")


class ToolImportError(ValueError):
    """The uploaded content does not match the declared input format."""


@dataclass
class ToolParseResult:
    findings: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Secret redaction
# ---------------------------------------------------------------------------

_GITLEAKS_SECRET_KEYS = frozenset({"Secret", "Match", "Line", "Message", "Author", "Email"})
_TRIVY_SECRET_KEYS = frozenset({"Match", "Code"})
_SARIF_ALWAYS_DROP = frozenset({"snippet", "contextRegion"})
_SARIF_SECRET_DROP = frozenset({"partialFingerprints", "fingerprints", "fixes"})


def _collect_strings(value: Any, sink: set[str]) -> None:
    if isinstance(value, str):
        if len(value.strip()) >= 4:
            sink.add(value.strip())
    elif isinstance(value, dict):
        for item in value.values():
            _collect_strings(item, sink)
    elif isinstance(value, list):
        for item in value:
            _collect_strings(item, sink)


def _drop_keys(value: Any, keys: frozenset[str], removed: set[str]) -> Any:
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key in keys:
                _collect_strings(item, removed)
                continue
            out[key] = _drop_keys(item, keys, removed)
        return out
    if isinstance(value, list):
        return [_drop_keys(item, keys, removed) for item in value]
    return value


def _sarif_drop_secret_messages(value: Any, removed: set[str]) -> Any:
    """For secret-scanner SARIF, replace result and location messages with a fixed text."""

    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key == "message" and isinstance(item, dict):
                _collect_strings(item, removed)
                out[key] = {"text": SECRET_MESSAGE}
                continue
            out[key] = _sarif_drop_secret_messages(item, removed)
        return out
    if isinstance(value, list):
        return [_sarif_drop_secret_messages(item, removed) for item in value]
    return value


def _mask_text(text: str, secrets: tuple[str, ...]) -> str:
    # Collect every occurrence of every secret, then redact the merged spans, so
    # overlapping or adjacent secrets leave no fragment and the result does not
    # depend on the order in which the secrets are tried.
    spans: list[tuple[int, int]] = []
    for secret in secrets:
        start = text.find(secret)
        while start != -1:
            spans.append((start, start + len(secret)))
            start = text.find(secret, start + 1)
    if not spans:
        return text
    spans.sort()
    merged: list[list[int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    parts: list[str] = []
    last = 0
    for start, end in merged:
        parts.append(text[last:start])
        parts.append(REDACTED)
        last = end
    parts.append(text[last:])
    return "".join(parts)


def mask_values(value: Any, secrets: set[str]) -> Any:
    """Replace any occurrence of a removed secret string inside retained strings."""

    ordered = tuple(sorted((secret for secret in secrets if secret), key=lambda item: (-len(item), item)))
    if not ordered:
        return value
    return _mask_deep(value, ordered)


def _mask_deep(value: Any, secrets: tuple[str, ...]) -> Any:
    if isinstance(value, str):
        return _mask_text(value, secrets)
    if isinstance(value, dict):
        return {key: _mask_deep(item, secrets) for key, item in value.items()}
    if isinstance(value, list):
        return [_mask_deep(item, secrets) for item in value]
    return value


def _sarif_is_secret_category(category: str | None) -> bool:
    return category == "secrets"


# Semgrep: matched source lines, metavariable values and traces are code, not findings data.
_SEMGREP_CODE_KEYS = frozenset(
    {"lines", "metavars", "dataflow_trace", "fix", "fix_regex", "fixed_lines", "rendered_fix", "extra_extra"}
)
_SEMGREP_SECRET_KEYS = frozenset({"message", "fingerprint", "secret_hash", "validation_state", "historical_info"})
_SEMGREP_ERROR_DROP = frozenset({"message", "long_msg", "short_msg", "spans", "help"})
_SEMGREP_SECRET_RULE_RE = re.compile(
    r"secret|hard-?coded|password|passwd|credential|api-?key|private-?key|token", re.IGNORECASE
)
_SECRET_CWES = frozenset({"CWE-798", "CWE-259", "CWE-321"})


def _semgrep_secret_like(result: dict[str, Any], category: str | None) -> bool:
    if category == "secrets":
        return True
    extra = result.get("extra") if isinstance(result.get("extra"), dict) else {}
    metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
    subcategories = metadata.get("subcategory")
    subcategories = subcategories if isinstance(subcategories, list) else [subcategories]
    if str(metadata.get("category") or "").lower() == "secrets" or any(
        str(item or "").lower() in {"secrets", "secret"} for item in subcategories
    ):
        return True
    if _SEMGREP_SECRET_RULE_RE.search(str(result.get("check_id") or "")):
        return True
    return bool(_SECRET_CWES & set(_semgrep_cwes(metadata)))


def _sanitize_semgrep(raw: Any, category: str | None, removed: set[str]) -> Any:
    if not isinstance(raw, dict):
        return raw
    out = dict(raw)
    if isinstance(raw.get("results"), list):
        results = []
        for result in raw["results"]:
            extra = result.get("extra") if isinstance(result, dict) else None
            if not isinstance(extra, dict):
                results.append(result)
                continue
            secret_like = _semgrep_secret_like(result, category)
            if secret_like:
                # Matched text, not the hashes, states and placeholders ("requires login") around it.
                for key in ("lines", "message", "metavars", "fix", "fixed_lines", "rendered_fix"):
                    if key in extra:
                        _collect_strings(extra[key], removed)
                removed.discard("requires login")
            cleaned = _drop_keys(
                extra, _SEMGREP_CODE_KEYS | (_SEMGREP_SECRET_KEYS if secret_like else frozenset()), set()
            )
            if secret_like:
                cleaned["message"] = SECRET_MESSAGE
            results.append({**result, "extra": cleaned})
        out["results"] = results
    if isinstance(raw.get("errors"), list):
        # Error messages quote the offending source.
        out["errors"] = [
            _drop_keys(error, _SEMGREP_ERROR_DROP, set()) if isinstance(error, dict) else error
            for error in raw["errors"]
        ]
    return out


# Checkov: code blocks and evaluated values quote the scanned files.
_CHECKOV_CODE_KEYS = frozenset({"code_block", "fixed_definition", "evaluations", "entity_tags", "connected_node"})
_CHECKOV_SECRET_KEYS = frozenset({"details", "resource", "resource_address", "bc_check_id"})


def _checkov_reports(raw: Any) -> list[dict[str, Any]]:
    reports = raw if isinstance(raw, list) else [raw]
    return [report for report in reports if isinstance(report, dict)]


def _sanitize_checkov(raw: Any, removed: set[str]) -> Any:
    def clean_report(report: Any) -> Any:
        if not isinstance(report, dict):
            return report
        secrets = str(report.get("check_type") or "").lower() == "secrets"
        results = report.get("results")
        if not isinstance(results, dict):
            return report
        cleaned: dict[str, Any] = {}
        for bucket, records in results.items():
            if not isinstance(records, list):
                cleaned[bucket] = records
                continue
            rows = []
            for record in records:
                if not isinstance(record, dict):
                    rows.append(record)
                    continue
                if secrets:
                    for key in (*_CHECKOV_CODE_KEYS, *_CHECKOV_SECRET_KEYS):
                        if key in record:
                            _collect_strings(record[key], removed)
                keys = _CHECKOV_CODE_KEYS | (_CHECKOV_SECRET_KEYS if secrets else frozenset())
                row = _drop_keys(record, keys, set())
                if secrets:
                    # The resource of a secrets check embeds a hash of the secret.
                    row["resource"] = ""
                rows.append(row)
            cleaned[bucket] = rows
        return {**report, "results": cleaned}

    if isinstance(raw, list):
        return [clean_report(report) for report in raw]
    return clean_report(raw)


def sanitize_tool_raw(input_format: str, raw: Any, *, category: str | None = None) -> tuple[Any, set[str]]:
    """Return (sanitized copy, removed secret-bearing strings). Never mutates ``raw``."""

    removed: set[str] = set()
    value = copy.deepcopy(raw)
    if input_format == "gitleaks":
        value = _drop_keys(value, _GITLEAKS_SECRET_KEYS, removed)
    elif input_format == "trivy":
        value = _drop_keys(value, _TRIVY_SECRET_KEYS, removed)
    elif input_format == "semgrep":
        value = _sanitize_semgrep(value, category, removed)
    elif input_format == "checkov":
        value = _sanitize_checkov(value, removed)
    elif input_format == "sarif":
        value = _drop_keys(value, _SARIF_ALWAYS_DROP, set())
        if _sarif_is_secret_category(category):
            value = _drop_keys(value, _SARIF_SECRET_DROP, removed)
            value = _sarif_drop_secret_messages(value, removed)
    # Values that were removed above must not survive anywhere else either
    # (for example inside a description that quoted the match).
    secret_like = {item for item in removed if _looks_secret_bearing(item)}
    return mask_values(value, secret_like), secret_like


def _looks_secret_bearing(value: str) -> bool:
    # Fixed boilerplate (rule ids, our replacement text) is not a secret; any
    # other removed string of reasonable length is treated as one.
    return len(value) >= 4 and value != REDACTED


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


_WINDOWS_ROOT_RE = re.compile(r"^[A-Za-z]:/")
_LABEL_PREFIX = "@label:"
_PATH_FORMATS = frozenset({"sarif", "semgrep", "gitleaks", "osv-scanner", "trivy", "checkov", "dotnet-vulnerable"})


def _is_absolute_root(root: str) -> bool:
    return root.startswith("/") or bool(_WINDOWS_ROOT_RE.match(root))


def _relative(path: Any, target_root: str | None) -> str:
    """Repository-relative POSIX path; absolute paths under ``target_root`` lose that prefix."""

    if not isinstance(path, str) or not path.strip():
        return ""
    text = path.strip().replace("\\", "/")
    if text.startswith("file://"):
        text = unquote(text[len("file://") :])
        if re.match(r"^/[A-Za-z]:/", text):
            text = text[1:]
    root = (target_root or "").strip().replace("\\", "/").rstrip("/")
    if root.startswith(_LABEL_PREFIX):
        # A label (the tree's directory name) instead of a host path: absolute paths in the output are
        # cut after the first directory of that name.
        marker = f"/{root[len(_LABEL_PREFIX) :]}/"
        index = f"/{text.lstrip('/')}".find(marker) if _is_absolute_root(text) else -1
        if index != -1:
            text = f"/{text.lstrip('/')}"[index + len(marker) :]
    elif root and _is_absolute_root(root):
        # Windows drive paths compare case-insensitively.
        windows = bool(_WINDOWS_ROOT_RE.match(root))
        head = text[: len(root) + 1]
        if (head.casefold() if windows else head) == ((root + "/").casefold() if windows else root + "/"):
            text = text[len(root) + 1 :]
    return display_relative_path(text)


def _max_severity(values: list[str]) -> str:
    cleaned = [str(value).strip().lower() for value in values if str(value or "").strip()]
    if not cleaned:
        return "unknown"
    ranked = sorted(cleaned, key=lambda item: _SEVERITY_ORDER.index(item) if item in _SEVERITY_ORDER else 99)
    return ranked[0]


def _int_or_zero(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return number if number > 0 else 0


def _location(path: str, start: int, end: int | None = None) -> str:
    if not path:
        return ""
    if start <= 0:
        return path
    if end and end > start:
        return f"{path}:{start}-{end}"
    return f"{path}:{start}"


def _component_finding(
    *,
    tool: str,
    tool_version: str,
    ecosystem: str,
    component: str,
    version: str,
    advisory_id: str,
    aliases: list[str],
    title: str,
    description: str,
    severity: str,
    cwes: list[str],
    manifest_path: str,
    fixed_version: str = "",
    extra: dict[str, Any] | None = None,
    category: str = "sca",
    severity_reported: str | None = None,
) -> dict[str, Any]:
    cwe = cwes[0] if cwes else DEPENDENCY_CWE
    version_text = version or "unknown version"
    summary = (
        f"The dependency {component} ({version_text}) is affected by advisory {advisory_id}"
        f"{': ' + title if title else ''}. Whether the application reaches the vulnerable functionality "
        "has not been established by the tool."
    )
    recommendation = (
        f"Upgrade {component} to {fixed_version} or later, or remove the dependency."
        if fixed_version
        else f"Upgrade {component} to a release that fixes {advisory_id}, or remove the dependency."
    )
    original = {
        "tool": tool,
        "tool_version": tool_version,
        "category": category,
        "ecosystem": ecosystem,
        "component": component,
        "version": version,
        "advisory_id": advisory_id,
        "aliases": aliases,
        "severity": severity,
        "severity_reported": severity if severity_reported is None else severity_reported,
        "cwes": cwes,
        "fixed_version": fixed_version,
        "rule_id": advisory_id,
        "manifest_path": manifest_path,
        "project": posixpath.dirname(manifest_path),
    }
    if extra:
        original.update(extra)
    return {
        "title": f"Vulnerable dependency {component} ({version_text}): {advisory_id}",
        "summary": summary,
        "finding_class": "vulnerable_component",
        "vulnerability_type": "vulnerable dependency",
        "cwe": cwe,
        "asvs_requirements": [],
        "file_path": manifest_path,
        "line": 0,
        "evidence_locations": [manifest_path] if manifest_path else [],
        "explanation": bounded_text(description, 4000),
        "attack_scenario": (
            "An attacker who can reach functionality that uses the vulnerable component may exploit the "
            "published weakness; exploitability depends on how the application uses the component."
        ),
        "preconditions": ["The vulnerable functionality of the component is reachable from attacker-influenced input."],
        "assumptions": ["The dependency version reported by the tool is the version deployed."],
        "malicious_actor": "Depends on how the vulnerable component is exposed",
        "malicious_input_example": "not applicable",
        "trigger_flow": f"application -> {component} ({version_text})",
        "confidence": "medium",
        "verification_needed": "human",
        "recommendation": recommendation,
        "original": original,
    }


# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------

_SARIF_LEVEL_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "informational"}
_PRECISION_CONFIDENCE = {"very-high": "high", "high": "high", "medium": "medium", "low": "low"}


def _sarif_rule_cwes(rule: dict[str, Any], result: dict[str, Any]) -> list[str]:
    candidates: list[Any] = []
    for holder in (result.get("properties"), rule.get("properties")):
        if isinstance(holder, dict):
            for key in ("cwe", "cwes", "CWE"):
                value = holder.get(key)
                candidates.extend(value if isinstance(value, list) else [value])
            tags = holder.get("tags")
            if isinstance(tags, list):
                candidates.extend(tag for tag in tags if isinstance(tag, str) and "cwe" in tag.lower())
    for relationship in rule.get("relationships") or []:
        target = relationship.get("target") if isinstance(relationship, dict) else None
        if not isinstance(target, dict):
            continue
        component = target.get("toolComponent")
        if isinstance(component, dict) and str(component.get("name", "")).upper() == "CWE":
            candidates.append(f"CWE-{target.get('id')}")
    for taxon in result.get("taxa") or []:
        if isinstance(taxon, dict):
            component = taxon.get("toolComponent")
            if isinstance(component, dict) and str(component.get("name", "")).upper() == "CWE":
                candidates.append(f"CWE-{taxon.get('id')}")
    return extract_cwes(candidates)


def _sarif_fingerprints(result: dict[str, Any], category: str) -> dict[str, Any]:
    """The producer's own result fingerprints (never for secret scanners: they may derive from the secret)."""

    if category == "secrets":
        return {}
    out: dict[str, Any] = {}
    for key in ("partialFingerprints", "fingerprints"):
        value = result.get(key)
        if isinstance(value, dict) and value:
            out["tool_" + ("partial_fingerprints" if key == "partialFingerprints" else "fingerprints")] = {
                bounded_text(name, 100): bounded_text(item, 200) for name, item in list(value.items())[:5]
            }
    return out


def _sarif_text(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("text") or value.get("markdown") or "")
    return str(value or "")


# Compiler-hosted analyzers (Roslyn: `dotnet build` error logs) report every diagnostic. For those runs only
# security-relevant results are imported: a rule id with one of these prefixes, a rule or result in the
# "Security" category or tagged security/SDL, or one that carries a CWE. The skipped ones are counted in
# the run summary. OPENKRITT_SARIF_SECURITY_RULES (comma-separated prefixes) replaces the default prefixes;
# OPENKRITT_SARIF_COMPILER_FILTER=off imports everything.
DEFAULT_COMPILER_SECURITY_PREFIXES = (
    "SCS",  # Security Code Scan
    "SEC",  # SecurityCodeScan-style ids and Puma Scan
    "CA23",  # .NET analyzers: insecure deserialization and related (CA2300 to CA2399)
    "CA3",  # .NET analyzers: injection and cryptography (CA3001 to CA3147)
    "CA5",  # .NET analyzers: security rules (CA5350 to CA5405)
    "CA2100",
    "CA2109",
    "CA2119",
    "CA2153",
)
_COMPILER_TOOL_RE = re.compile(r"compiler|roslyn|\.net", re.IGNORECASE)


def _compiler_security_prefixes() -> tuple[str, ...]:
    configured = os.environ.get("OPENKRITT_SARIF_SECURITY_RULES", "")
    prefixes = tuple(item.strip() for item in configured.split(",") if item.strip())
    return prefixes or DEFAULT_COMPILER_SECURITY_PREFIXES


def _compiler_filter_enabled(driver_name: str) -> bool:
    if os.environ.get("OPENKRITT_SARIF_COMPILER_FILTER", "").strip().lower() == "off":
        return False
    return bool(_COMPILER_TOOL_RE.search(driver_name))


def _security_relevant(rule_id: str, rule: dict[str, Any], result: dict[str, Any], cwes: list[str]) -> bool:
    if cwes or rule_id.upper().startswith(tuple(prefix.upper() for prefix in _compiler_security_prefixes())):
        return True
    for holder in (result.get("properties"), rule.get("properties")):
        if not isinstance(holder, dict):
            continue
        if str(holder.get("category") or "").strip().lower() == "security":
            return True
        tags = holder.get("tags")
        if isinstance(tags, list) and any(str(tag).strip().lower() in {"security", "sdl"} for tag in tags):
            return True
    return False


def _parse_sarif(raw: Any, *, category: str, tool_name: str, tool_version: str, target_root: str | None):
    if not isinstance(raw, dict) or not isinstance(raw.get("runs"), list):
        raise ToolImportError("SARIF content must be an object with a runs array")
    version = str(raw.get("version") or "")
    if version and version != "2.1.0":
        raise ToolImportError(f"unsupported SARIF version {version!r}; expected 2.1.0")
    findings: list[dict[str, Any]] = []
    rule_count = 0
    artifact_count = 0
    skipped = {"passed": 0, "suppressed": 0}
    non_security: dict[str, int] = {}
    tools: list[str] = []
    for run in raw["runs"]:
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver") or {}) if isinstance(run.get("tool"), dict) else {}
        run_tool = str(driver.get("name") or tool_name or "sarif")
        run_version = str(driver.get("semanticVersion") or driver.get("version") or tool_version or "")
        tools.append(f"{run_tool} {run_version}".strip())
        filter_compiler = _compiler_filter_enabled(str(driver.get("name") or ""))
        rules = [rule for rule in driver.get("rules") or [] if isinstance(rule, dict)]
        for extension in (run.get("tool") or {}).get("extensions") or []:
            if isinstance(extension, dict):
                rules.extend(rule for rule in extension.get("rules") or [] if isinstance(rule, dict))
        rule_count += len(rules)
        artifact_count += len(run.get("artifacts") or [])
        rules_by_id = {str(rule.get("id")): rule for rule in rules if rule.get("id")}
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            if str(result.get("kind") or "fail") in {"pass", "notApplicable", "informational"}:
                skipped["passed"] += 1
                continue
            suppressions = result.get("suppressions") or []
            if any(isinstance(item, dict) and item.get("status", "accepted") == "accepted" for item in suppressions):
                skipped["suppressed"] += 1
                continue
            rule: dict[str, Any] = {}
            index = result.get("ruleIndex")
            if isinstance(index, int) and 0 <= index < len(rules):
                rule = rules[index]
            elif result.get("ruleId") and str(result["ruleId"]) in rules_by_id:
                rule = rules_by_id[str(result["ruleId"])]
            rule_id = str(result.get("ruleId") or rule.get("id") or "unknown-rule")
            level = str(result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning")
            properties = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
            security_severity = properties.get("security-severity")
            severity = _SARIF_LEVEL_SEVERITY.get(level, "medium")
            path = ""
            start = end = 0
            for location in result.get("locations") or []:
                physical = location.get("physicalLocation") if isinstance(location, dict) else None
                if not isinstance(physical, dict):
                    continue
                artifact = physical.get("artifactLocation") or {}
                path = _relative(artifact.get("uri"), target_root)
                region = physical.get("region") or {}
                start = _int_or_zero(region.get("startLine"))
                end = _int_or_zero(region.get("endLine")) or start
                if path:
                    break
            rule_title = _sarif_text(rule.get("shortDescription")) or str(rule.get("name") or rule_id)
            message = _sarif_text(result.get("message"))
            cwes = _sarif_rule_cwes(rule, result)
            if filter_compiler and not _security_relevant(rule_id, rule, result, cwes):
                non_security[rule_id] = non_security.get(rule_id, 0) + 1
                continue
            if category == "secrets":
                finding_class, cwe = "insecure_configuration", SECRET_CWE
                vulnerability_type = "hard-coded secret"
            elif category == "iac":
                finding_class, cwe = "insecure_configuration", cwes[0] if cwes else CWE_UNKNOWN
                vulnerability_type = "insecure configuration"
            elif category in {"sca", "container"}:
                finding_class, cwe = "vulnerable_component", cwes[0] if cwes else DEPENDENCY_CWE
                vulnerability_type = "vulnerable dependency"
            else:
                finding_class, cwe = "vulnerability", cwes[0] if cwes else CWE_UNKNOWN
                vulnerability_type = bounded_text(rule.get("name") or rule_id, 200)
            confidence = _PRECISION_CONFIDENCE.get(str(properties.get("precision") or "").lower(), "medium")
            if category == "iac":
                confidence = "high"
            findings.append(
                {
                    "title": bounded_text(f"{rule_title} ({rule_id})", 300),
                    "summary": bounded_text(message or rule_title, 2000),
                    "finding_class": finding_class,
                    "vulnerability_type": vulnerability_type,
                    "cwe": cwe,
                    "asvs_requirements": [],
                    "file_path": path,
                    "line": start,
                    "evidence_locations": [loc] if (loc := _location(path, start, end)) else [],
                    "explanation": bounded_text(_sarif_text(rule.get("fullDescription")) or message, 4000),
                    "attack_scenario": "",
                    "preconditions": [],
                    "assumptions": [],
                    "malicious_actor": "",
                    "malicious_input_example": "not applicable",
                    "trigger_flow": "",
                    "confidence": confidence,
                    "verification_needed": "none" if category == "iac" else "human",
                    "recommendation": bounded_text(_sarif_text(rule.get("help")), 2000),
                    "original": {
                        "tool": run_tool,
                        "tool_version": run_version,
                        "category": category,
                        "rule_id": rule_id,
                        "level": level,
                        "security_severity": security_severity,
                        "severity": severity,
                        "severity_reported": level,
                        "cwes": cwes,
                        "rule_name": bounded_text(rule.get("name"), 200),
                        "help_uri": bounded_text(rule.get("helpUri"), 500),
                        **_sarif_fingerprints(result, category),
                    },
                }
            )
    summary = {
        "tools": tools,
        "rule_count": rule_count,
        "files_scanned": artifact_count or None,
        "skipped": {**skipped, "non_security": sum(non_security.values())} if non_security else skipped,
        **(
            {"non_security_rules": dict(sorted(non_security.items(), key=lambda item: (-item[1], item[0]))[:20])}
            if non_security
            else {}
        ),
    }
    return findings, summary


# ---------------------------------------------------------------------------
# CycloneDX 1.4 - 1.6
# ---------------------------------------------------------------------------


def _cyclonedx_components(raw: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}

    def walk(items: Any) -> None:
        for item in items or []:
            if not isinstance(item, dict):
                continue
            ref = item.get("bom-ref") or item.get("purl")
            if ref:
                out[str(ref)] = item
            walk(item.get("components"))

    metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    if isinstance(metadata.get("component"), dict):
        walk([metadata["component"]])
    walk(raw.get("components"))
    return out


def _purl_ecosystem(purl: str) -> str:
    match = re.match(r"^pkg:([a-zA-Z0-9.+-]+)/", purl or "")
    return match.group(1).lower() if match else ""


def _parse_cyclonedx(raw: Any, *, tool_name: str, tool_version: str, target_root: str | None, manifest_path: str):
    if not isinstance(raw, dict) or raw.get("bomFormat") != "CycloneDX":
        raise ToolImportError("CycloneDX content must be an object with bomFormat CycloneDX")
    spec_version = str(raw.get("specVersion") or "")
    if spec_version not in {"1.4", "1.5", "1.6"}:
        raise ToolImportError(f"unsupported CycloneDX specVersion {spec_version!r}; expected 1.4 to 1.6")
    components = _cyclonedx_components(raw)
    findings: list[dict[str, Any]] = []
    skipped = {"not_affected": 0}
    for vulnerability in raw.get("vulnerabilities") or []:
        if not isinstance(vulnerability, dict):
            continue
        analysis = vulnerability.get("analysis") if isinstance(vulnerability.get("analysis"), dict) else {}
        if str(analysis.get("state") or "") in {"not_affected", "false_positive", "resolved"}:
            skipped["not_affected"] += 1
            continue
        advisory_id = str(vulnerability.get("id") or "unknown-advisory")
        aliases = [
            str(reference.get("id"))
            for reference in vulnerability.get("references") or []
            if isinstance(reference, dict) and reference.get("id")
        ]
        aliases += [
            str(advisory.get("url"))
            for advisory in vulnerability.get("advisories") or []
            if isinstance(advisory, dict) and advisory.get("url")
        ]
        severity = _max_severity(
            [rating.get("severity") for rating in vulnerability.get("ratings") or [] if isinstance(rating, dict)]
        )
        cwes = extract_cwes(vulnerability.get("cwes") or [])
        description = str(vulnerability.get("description") or vulnerability.get("detail") or "")
        for affected in vulnerability.get("affects") or []:
            if not isinstance(affected, dict):
                continue
            versions = affected.get("versions") or []
            if versions and all(isinstance(item, dict) and item.get("status") == "unaffected" for item in versions):
                skipped["not_affected"] += 1
                continue
            ref = str(affected.get("ref") or "")
            component = components.get(ref, {})
            name = str(component.get("name") or ref or "unknown-component")
            group = str(component.get("group") or "")
            full_name = f"{group}/{name}" if group else name
            version = str(component.get("version") or "")
            if not version:
                affected_versions = [
                    str(item.get("version")) for item in versions if isinstance(item, dict) and item.get("version")
                ]
                version = affected_versions[0] if affected_versions else ""
            findings.append(
                _component_finding(
                    tool=tool_name or "cyclonedx",
                    tool_version=tool_version,
                    ecosystem=_purl_ecosystem(str(component.get("purl") or ref)),
                    component=full_name,
                    version=version,
                    advisory_id=advisory_id,
                    aliases=bounded_list(aliases, item_limit=300, max_items=20),
                    title=bounded_text(vulnerability.get("description"), 200),
                    description=description,
                    severity=severity,
                    cwes=cwes,
                    manifest_path=manifest_path,
                    fixed_version="",
                    extra={"purl": str(component.get("purl") or "")},
                )
            )
    summary = {
        "spec_version": spec_version,
        "component_count": len(components),
        "rule_count": None,
        "files_scanned": None,
        "skipped": skipped,
    }
    return findings, summary


# ---------------------------------------------------------------------------
# OSV-Scanner JSON
# ---------------------------------------------------------------------------


def _osv_severity(vulnerability: dict[str, Any]) -> str:
    database_specific = vulnerability.get("database_specific")
    if isinstance(database_specific, dict) and database_specific.get("severity"):
        return str(database_specific["severity"]).lower()
    return "unknown"


def _osv_cwes(vulnerability: dict[str, Any]) -> list[str]:
    values: list[Any] = []
    database_specific = vulnerability.get("database_specific")
    if isinstance(database_specific, dict):
        values.extend(database_specific.get("cwe_ids") or [])
    for affected in vulnerability.get("affected") or []:
        if isinstance(affected, dict) and isinstance(affected.get("database_specific"), dict):
            values.extend(affected["database_specific"].get("cwe_ids") or [])
    return extract_cwes(values)


def _osv_fixed(vulnerability: dict[str, Any], package_name: str) -> str:
    for affected in vulnerability.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") if isinstance(affected.get("package"), dict) else {}
        if package.get("name") and package.get("name") != package_name:
            continue
        for range_item in affected.get("ranges") or []:
            for event in (range_item or {}).get("events") or []:
                if isinstance(event, dict) and event.get("fixed"):
                    return str(event["fixed"])
    return ""


def osv_affected_ranges(vulnerability: dict[str, Any], package_name: str) -> list[str]:
    ranges: list[str] = []
    for affected in vulnerability.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") if isinstance(affected.get("package"), dict) else {}
        if package.get("name") and package.get("name") != package_name:
            continue
        for range_item in affected.get("ranges") or []:
            introduced = fixed = last = ""
            for event in (range_item or {}).get("events") or []:
                if not isinstance(event, dict):
                    continue
                introduced = str(event.get("introduced", introduced) or introduced)
                fixed = str(event.get("fixed", fixed) or fixed)
                last = str(event.get("last_affected", last) or last)
            parts = []
            if introduced:
                parts.append(f">={introduced}")
            if fixed:
                parts.append(f"<{fixed}")
            elif last:
                parts.append(f"<={last}")
            if parts:
                ranges.append(" ".join(parts))
    return ranges


def _parse_osv(raw: Any, *, tool_name: str, tool_version: str, target_root: str | None):
    if not isinstance(raw, dict) or not isinstance(raw.get("results"), list):
        raise ToolImportError("OSV-Scanner content must be an object with a results array")
    findings: list[dict[str, Any]] = []
    sources: list[str] = []
    package_count = 0
    for result in raw["results"]:
        if not isinstance(result, dict):
            continue
        source = result.get("source") if isinstance(result.get("source"), dict) else {}
        manifest = _relative(source.get("path"), target_root)
        if manifest:
            sources.append(manifest)
        for package_entry in result.get("packages") or []:
            if not isinstance(package_entry, dict):
                continue
            package_count += 1
            package = package_entry.get("package") if isinstance(package_entry.get("package"), dict) else {}
            name = str(package.get("name") or "unknown-package")
            version = str(package.get("version") or "")
            ecosystem = str(package.get("ecosystem") or "")
            vulnerabilities = {
                str(item.get("id")): item
                for item in package_entry.get("vulnerabilities") or []
                if isinstance(item, dict) and item.get("id")
            }
            groups = [
                [str(identifier) for identifier in group.get("ids") or []]
                for group in package_entry.get("groups") or []
                if isinstance(group, dict) and group.get("ids")
            ]
            if not groups:
                groups = [[identifier] for identifier in vulnerabilities]
            for group in groups:
                members = [vulnerabilities[identifier] for identifier in group if identifier in vulnerabilities]
                if not members:
                    continue
                primary = sorted(group, key=lambda item: (not item.upper().startswith("GHSA-"), item))[0]
                lead = vulnerabilities.get(primary) or members[0]
                aliases: list[str] = []
                for member in members:
                    for alias in [member.get("id"), *(member.get("aliases") or [])]:
                        if alias and str(alias) != primary and str(alias) not in aliases:
                            aliases.append(str(alias))
                cwes: list[str] = []
                for member in members:
                    for cwe in _osv_cwes(member):
                        if cwe not in cwes:
                            cwes.append(cwe)
                findings.append(
                    _component_finding(
                        tool=tool_name or "osv-scanner",
                        tool_version=tool_version,
                        ecosystem=ecosystem,
                        component=name,
                        version=version,
                        advisory_id=primary,
                        aliases=aliases[:20],
                        title=bounded_text(lead.get("summary"), 200),
                        description=str(lead.get("details") or lead.get("summary") or ""),
                        severity=_max_severity([_osv_severity(member) for member in members]),
                        cwes=cwes,
                        manifest_path=manifest,
                        fixed_version=_osv_fixed(lead, name),
                        extra={"affected_ranges": osv_affected_ranges(lead, name)[:10]},
                    )
                )
    summary = {
        "targets": sorted(set(sources)),
        "package_count": package_count,
        "rule_count": None,
        "files_scanned": len(set(sources)) or None,
    }
    return findings, summary


# ---------------------------------------------------------------------------
# gitleaks JSON
# ---------------------------------------------------------------------------


def _secret_finding(
    *,
    tool: str,
    tool_version: str,
    rule_id: str,
    description: str,
    path: str,
    start: int,
    end: int,
    severity: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    label = description or rule_id
    original = {
        "tool": tool,
        "tool_version": tool_version,
        "category": "secrets",
        "rule_id": rule_id,
        "severity": severity,
        "secret_value": "removed at import",
    }
    if extra:
        original.update(extra)
    return {
        "title": bounded_text(f"Possible hard-coded secret ({label}) in {path or 'repository'}", 300),
        "summary": bounded_text(
            f"The secret scanner rule {rule_id} matched content that looks like a credential. The matched value "
            "was removed at import and is not stored; only the location and rule are kept.",
            2000,
        ),
        "finding_class": "insecure_configuration",
        "vulnerability_type": "hard-coded secret",
        "cwe": SECRET_CWE,
        "asvs_requirements": [],
        "file_path": path,
        "line": start,
        "evidence_locations": [loc] if (loc := _location(path, start, end)) else [],
        "explanation": bounded_text(f"Detected by rule {rule_id}: {description}", 2000),
        "attack_scenario": (
            "Anyone with read access to the source or build artifacts can reuse a valid embedded credential."
        ),
        "preconditions": ["Read access to the repository, an artifact built from it, or a leaked copy."],
        "assumptions": ["The matched value is a live credential rather than a placeholder or test value."],
        "malicious_actor": "Anyone who can read the source or derived artifacts",
        "malicious_input_example": "not applicable",
        "trigger_flow": f"{path or 'repository'} -> embedded credential",
        "confidence": "medium",
        "verification_needed": "human",
        "recommendation": "Remove the credential from source, rotate it, and load it from a secret store at runtime.",
        "original": original,
    }


def _parse_gitleaks(raw: Any, *, tool_name: str, tool_version: str, target_root: str | None):
    leaks = raw.get("findings") if isinstance(raw, dict) else raw
    if not isinstance(leaks, list):
        raise ToolImportError("gitleaks content must be a JSON array of findings")
    findings: list[dict[str, Any]] = []
    rules: set[str] = set()
    files: set[str] = set()
    for leak in leaks:
        if not isinstance(leak, dict):
            continue
        rule_id = str(leak.get("RuleID") or "unknown-rule")
        rules.add(rule_id)
        path = _relative(leak.get("File") or leak.get("SymlinkFile"), target_root)
        if path:
            files.add(path)
        start = _int_or_zero(leak.get("StartLine"))
        end = _int_or_zero(leak.get("EndLine")) or start
        findings.append(
            _secret_finding(
                tool=tool_name or "gitleaks",
                tool_version=tool_version,
                rule_id=rule_id,
                description=bounded_text(leak.get("Description"), 200),
                path=path,
                start=start,
                end=end,
                severity="high",
                extra={
                    "commit": bounded_text(leak.get("Commit"), 64),
                    # gitleaks builds its fingerprint from the file path it scanned, which is a host path.
                    "fingerprint": bounded_text(
                        str(leak.get("Fingerprint") or "").replace(str(leak.get("File") or "\0"), path), 300
                    ),
                },
            )
        )
    summary = {"rule_count": len(rules), "files_with_findings": len(files), "files_scanned": None}
    return findings, summary


# ---------------------------------------------------------------------------
# Trivy JSON
# ---------------------------------------------------------------------------


def _parse_trivy(raw: Any, *, tool_name: str, tool_version: str, target_root: str | None, category: str = "other"):
    # Trivy omits Results when nothing was scanned; SchemaVersion or ArtifactName identify its report.
    if (
        not isinstance(raw, dict)
        or not isinstance(raw.get("Results", []), list)
        or not any(key in raw for key in ("Results", "SchemaVersion", "ArtifactName"))
    ):
        raise ToolImportError("Trivy content must be a Trivy JSON report (SchemaVersion, ArtifactName, Results)")
    findings: list[dict[str, Any]] = []
    targets: list[str] = []
    misconfig_checks = 0
    skipped = {"passed": 0}
    tool = tool_name or "trivy"
    # Image scans (and runs the operator filed as "container") report package vulnerabilities as container findings.
    vulnerability_category = (
        "container" if category == "container" or raw.get("ArtifactType") == "container_image" else "sca"
    )
    artifact_name = bounded_text(raw.get("ArtifactName"), 300)
    if _is_absolute_root(artifact_name.replace("\\", "/")):
        # A scanned directory: keep its name, not the host path.
        artifact_name = posixpath.basename(artifact_name.replace("\\", "/").rstrip("/"))
    for result in raw.get("Results") or []:
        if not isinstance(result, dict):
            continue
        target = _relative(result.get("Target"), target_root)
        if target:
            targets.append(target)
        for vulnerability in result.get("Vulnerabilities") or []:
            if not isinstance(vulnerability, dict):
                continue
            name = str(vulnerability.get("PkgName") or vulnerability.get("PkgID") or "unknown-package")
            advisory_id = str(vulnerability.get("VulnerabilityID") or "unknown-advisory")
            aliases = [str(item) for item in vulnerability.get("VendorIDs") or [] if item]
            if vulnerability.get("PrimaryURL"):
                aliases.append(str(vulnerability["PrimaryURL"]))
            identifier = (
                vulnerability.get("PkgIdentifier") if isinstance(vulnerability.get("PkgIdentifier"), dict) else {}
            )
            findings.append(
                _component_finding(
                    tool=tool,
                    tool_version=tool_version,
                    ecosystem=str(result.get("Type") or ""),
                    component=name,
                    version=str(vulnerability.get("InstalledVersion") or ""),
                    advisory_id=advisory_id,
                    aliases=aliases,
                    title=bounded_text(vulnerability.get("Title"), 200),
                    description=str(vulnerability.get("Description") or vulnerability.get("Title") or ""),
                    severity=str(vulnerability.get("Severity") or "unknown").lower(),
                    cwes=extract_cwes(vulnerability.get("CweIDs") or []),
                    manifest_path=target,
                    fixed_version=str(vulnerability.get("FixedVersion") or ""),
                    category=vulnerability_category,
                    extra={
                        "purl": bounded_text(identifier.get("PURL"), 300),
                        "trivy_class": bounded_text(result.get("Class"), 40),
                        "artifact_name": artifact_name,
                        "pkg_path": bounded_text(vulnerability.get("PkgPath"), 300),
                        "status": bounded_text(vulnerability.get("Status"), 40),
                        # OS packages belong to the image, not to a project directory.
                        **({"project": ""} if result.get("Class") == "os-pkgs" else {}),
                    },
                )
            )
        summary_block = result.get("MisconfSummary") if isinstance(result.get("MisconfSummary"), dict) else {}
        misconfig_checks += _int_or_zero(summary_block.get("Successes")) + _int_or_zero(summary_block.get("Failures"))
        for misconfiguration in result.get("Misconfigurations") or []:
            if not isinstance(misconfiguration, dict):
                continue
            if str(misconfiguration.get("Status") or "FAIL").upper() != "FAIL":
                skipped["passed"] += 1
                continue
            cause = (
                misconfiguration.get("CauseMetadata") if isinstance(misconfiguration.get("CauseMetadata"), dict) else {}
            )
            start = _int_or_zero(cause.get("StartLine"))
            end = _int_or_zero(cause.get("EndLine")) or start
            rule_id = str(misconfiguration.get("AVDID") or misconfiguration.get("ID") or "unknown-check")
            title = bounded_text(misconfiguration.get("Title") or rule_id, 200)
            findings.append(
                _iac_finding(
                    tool=tool,
                    tool_version=tool_version,
                    rule_id=rule_id,
                    title=title,
                    message=bounded_text(misconfiguration.get("Message") or misconfiguration.get("Description"), 2000),
                    description=bounded_text(misconfiguration.get("Description"), 4000),
                    resolution=bounded_text(misconfiguration.get("Resolution"), 2000),
                    path=target,
                    start=start,
                    end=end,
                    severity=str(misconfiguration.get("Severity") or "unknown").lower(),
                    extra={
                        "resource": bounded_text(cause.get("Resource"), 300),
                        "provider": bounded_text(cause.get("Provider"), 100),
                    },
                )
            )
        for secret in result.get("Secrets") or []:
            if not isinstance(secret, dict):
                continue
            start = _int_or_zero(secret.get("StartLine"))
            end = _int_or_zero(secret.get("EndLine")) or start
            findings.append(
                _secret_finding(
                    tool=tool,
                    tool_version=tool_version,
                    rule_id=str(secret.get("RuleID") or "unknown-rule"),
                    description=bounded_text(secret.get("Title"), 200),
                    path=target,
                    start=start,
                    end=end,
                    severity=str(secret.get("Severity") or "unknown").lower(),
                    extra={"secret_category": bounded_text(secret.get("Category"), 100)},
                )
            )
    summary = {
        "targets": sorted(set(targets)),
        "files_scanned": len(set(targets)) or None,
        "rule_count": misconfig_checks or None,
        "skipped": skipped,
        "schema_version": raw.get("SchemaVersion"),
        "artifact_name": artifact_name or None,
        "artifact_type": bounded_text(raw.get("ArtifactType"), 40) or None,
        "reported_tool_version": bounded_text((raw.get("Trivy") or {}).get("Version"), 100) or None
        if isinstance(raw.get("Trivy"), dict)
        else None,
    }
    return findings, summary


# ---------------------------------------------------------------------------
# npm audit (auditReportVersion 2)
# ---------------------------------------------------------------------------


def npm_advisory_id(advisory: dict[str, Any]) -> str:
    url = str(advisory.get("url") or "")
    match = _GHSA_RE.search(url)
    if match:
        return "GHSA-" + match.group(0)[5:].lower()
    source = advisory.get("source")
    if source not in (None, ""):
        return f"npm-advisory-{source}"
    return "unknown-advisory"


def npm_manifest_path(target: str | None) -> str:
    """The ``package.json`` beside the audited project (``package.json`` when unknown)."""

    relative = display_relative_path(target or "")
    if not relative or relative.startswith("../"):
        return "package.json"
    if posixpath.basename(relative) in {"package.json", "package-lock.json", "npm-shrinkwrap.json"}:
        directory = posixpath.dirname(relative)
        return f"{directory}/package.json" if directory else "package.json"
    return f"{relative}/package.json"


def iter_npm_audit_advisories(raw: Any):
    """Yield (package entry, advisory) pairs from an npm audit v2 report, one per advisory and package."""

    if not isinstance(raw, dict) or raw.get("auditReportVersion") != 2:
        raise ToolImportError("npm audit content must be an npm audit --json report with auditReportVersion 2")
    vulnerabilities = raw.get("vulnerabilities")
    if not isinstance(vulnerabilities, dict):
        raise ToolImportError("npm audit content must contain a vulnerabilities object")
    seen: set[tuple[str, str]] = set()
    for key in sorted(vulnerabilities):
        entry = vulnerabilities[key]
        if not isinstance(entry, dict):
            continue
        package = str(entry.get("name") or key)
        for advisory in entry.get("via") or []:
            # String entries name another vulnerable package (a transitive path);
            # that package's own entry carries the advisory object.
            if not isinstance(advisory, dict):
                continue
            advisory_package = str(advisory.get("name") or advisory.get("dependency") or package)
            if advisory_package != package:
                continue
            advisory_id = npm_advisory_id(advisory)
            if (package, advisory_id) in seen:
                continue
            seen.add((package, advisory_id))
            yield entry, advisory


def _fix_available_summary(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            "name": bounded_text(value.get("name"), 200),
            "version": bounded_text(value.get("version"), 100),
            "is_semver_major": bool(value.get("isSemVerMajor")),
        }
    return bool(value)


def _parse_npm_audit(raw: Any, *, tool_name: str, tool_version: str, target_root: str | None, target: str | None):
    manifest = npm_manifest_path(_relative(target, target_root) if target else None)
    findings: list[dict[str, Any]] = []
    packages: set[str] = set()
    for entry, advisory in iter_npm_audit_advisories(raw):
        package = str(entry.get("name") or advisory.get("name") or "unknown-package")
        packages.add(package)
        advisory_id = npm_advisory_id(advisory)
        url = str(advisory.get("url") or "")
        cvss = advisory.get("cvss") if isinstance(advisory.get("cvss"), dict) else {}
        fix = _fix_available_summary(entry.get("fixAvailable"))
        fixed_version = fix.get("version", "") if isinstance(fix, dict) and fix.get("name") == package else ""
        findings.append(
            _component_finding(
                tool=tool_name or "npm audit",
                tool_version=tool_version,
                ecosystem="npm",
                component=package,
                version=str(entry.get("range") or advisory.get("range") or ""),
                advisory_id=advisory_id,
                aliases=[url] if url else [],
                title=bounded_text(advisory.get("title"), 200),
                description=str(advisory.get("title") or ""),
                severity=str(advisory.get("severity") or entry.get("severity") or "unknown").lower(),
                cwes=extract_cwes(advisory.get("cwe") or []),
                manifest_path=manifest,
                fixed_version=fixed_version,
                extra={
                    "is_direct": bool(entry.get("isDirect")),
                    "advisory_range": bounded_text(advisory.get("range"), 200),
                    "cvss_score": cvss.get("score"),
                    "cvss_vector": bounded_text(cvss.get("vectorString"), 200),
                    "effects": bounded_list(entry.get("effects"), item_limit=200, max_items=50),
                    "nodes": bounded_list(entry.get("nodes"), item_limit=300, max_items=50),
                    "fix_available": fix,
                    "installed_version_known": False,
                },
            )
        )
    metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    dependencies = metadata.get("dependencies") if isinstance(metadata.get("dependencies"), dict) else {}
    summary = {
        "targets": [manifest],
        "files_scanned": 1,
        "rule_count": None,
        "vulnerable_packages": len(packages),
        "dependency_count": dependencies.get("total"),
    }
    return findings, summary


# ---------------------------------------------------------------------------
# Infrastructure-as-code finding (Trivy misconfigurations, Checkov)
# ---------------------------------------------------------------------------


def _iac_finding(
    *,
    tool: str,
    tool_version: str,
    rule_id: str,
    title: str,
    message: str,
    description: str,
    resolution: str,
    path: str,
    start: int,
    end: int,
    severity: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    original = {
        "tool": tool,
        "tool_version": tool_version,
        "category": "iac",
        "rule_id": rule_id,
        "severity": severity,
        "severity_reported": severity,
    }
    if extra:
        original.update(extra)
    return {
        "title": bounded_text(f"{title} ({rule_id}) in {path or 'configuration'}", 300),
        "summary": bounded_text(message or description, 2000),
        "finding_class": "insecure_configuration",
        "vulnerability_type": "insecure configuration",
        "cwe": CWE_UNKNOWN,
        "asvs_requirements": [],
        "file_path": path,
        "line": start,
        "evidence_locations": [loc] if (loc := _location(path, start, end)) else [],
        "explanation": bounded_text(description, 4000),
        "attack_scenario": "",
        "preconditions": [],
        "assumptions": ["The scanned configuration is the one used in deployment."],
        "malicious_actor": "",
        "malicious_input_example": "not applicable",
        "trigger_flow": f"{path or 'configuration'} -> {rule_id}",
        "confidence": "high",
        "verification_needed": "none",
        "recommendation": bounded_text(resolution, 2000),
        "original": original,
    }


# ---------------------------------------------------------------------------
# Semgrep JSON (semgrep --json; schema: semgrep_output_v1, cli_output)
# ---------------------------------------------------------------------------

_SEMGREP_LEVEL_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "info": "low",
    "inventory": "informational",
    "experiment": "informational",
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
}
_CONFIDENCE_LABELS = {"high": "high", "medium": "medium", "low": "low"}


def _semgrep_cwes(metadata: dict[str, Any]) -> list[str]:
    value = metadata.get("cwe")
    return extract_cwes(value if isinstance(value, list) else [value])


def _string_list(value: Any, *, limit: int = 5, item_limit: int = 300) -> list[str]:
    items = value if isinstance(value, list) else [value]
    return [bounded_text(item, item_limit) for item in items if isinstance(item, str) and item.strip()][:limit]


def _parse_semgrep(raw: Any, *, tool_name: str, tool_version: str, target_root: str | None, category: str):
    if not isinstance(raw, dict) or not isinstance(raw.get("results"), list):
        raise ToolImportError("Semgrep content must be a `semgrep --json` object with a results array")
    tool = tool_name or "semgrep"
    reported_version = bounded_text(raw.get("version"), 100)
    version = reported_version or tool_version
    findings: list[dict[str, Any]] = []
    rules: set[str] = set()
    skipped = {"ignored": 0}
    for result in raw["results"]:
        if not isinstance(result, dict):
            continue
        extra = result.get("extra") if isinstance(result.get("extra"), dict) else {}
        if extra.get("is_ignored") is True:
            skipped["ignored"] += 1
            continue
        rule_id = str(result.get("check_id") or "unknown-rule")
        rules.add(rule_id)
        path = _relative(result.get("path"), target_root)
        start = _int_or_zero((result.get("start") or {}).get("line") if isinstance(result.get("start"), dict) else 0)
        end = _int_or_zero((result.get("end") or {}).get("line") if isinstance(result.get("end"), dict) else 0) or start
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        reported = str(extra.get("severity") or "unknown").strip().lower()
        severity = _SEMGREP_LEVEL_SEVERITY.get(reported, reported or "unknown")
        message = extra.get("message") if isinstance(extra.get("message"), str) else ""
        cwes = _semgrep_cwes(metadata)
        if _semgrep_secret_like(result, category):
            finding = _secret_finding(
                tool=tool,
                tool_version=version,
                rule_id=rule_id,
                description=bounded_text(rule_id.rsplit(".", 1)[-1], 200),
                path=path,
                start=start,
                end=end,
                severity=severity,
                extra={"severity_reported": reported, "cwes": cwes},
            )
            findings.append(finding)
            continue
        classes = _string_list(metadata.get("vulnerability_class"), limit=1, item_limit=120)
        short_name = rule_id.rsplit(".", 1)[-1]
        confidence = _CONFIDENCE_LABELS.get(str(metadata.get("confidence") or "").lower(), "medium")
        findings.append(
            {
                "title": bounded_text(f"{short_name} ({rule_id})" if short_name != rule_id else rule_id, 300),
                "summary": bounded_text(message or rule_id, 2000),
                "finding_class": "vulnerability",
                "vulnerability_type": bounded_text(classes[0] if classes else short_name, 200),
                "cwe": cwes[0] if cwes else CWE_UNKNOWN,
                "asvs_requirements": [],
                "file_path": path,
                "line": start,
                "evidence_locations": [loc] if (loc := _location(path, start, end)) else [],
                "explanation": bounded_text(message, 4000),
                "attack_scenario": "",
                "preconditions": [],
                "assumptions": [],
                "malicious_actor": "",
                "malicious_input_example": "not applicable",
                "trigger_flow": "",
                "confidence": confidence,
                "verification_needed": "human",
                "recommendation": "",
                "original": {
                    "tool": tool,
                    "tool_version": version,
                    "category": "sast",
                    "rule_id": rule_id,
                    "severity": severity,
                    "severity_reported": reported,
                    "cwes": cwes,
                    "owasp": _string_list(metadata.get("owasp")),
                    "likelihood": bounded_text(metadata.get("likelihood"), 40),
                    "impact": bounded_text(metadata.get("impact"), 40),
                    "references": _string_list(metadata.get("references")),
                    "rule_source": bounded_text(metadata.get("source"), 300),
                },
            }
        )
    errors = [item for item in raw.get("errors") or [] if isinstance(item, dict)]
    paths = raw.get("paths") if isinstance(raw.get("paths"), dict) else {}
    scanned = paths.get("scanned") if isinstance(paths.get("scanned"), list) else None
    summary = {
        "rule_count": len(rules) or None,
        "files_scanned": len(scanned) if scanned is not None else None,
        "skipped": skipped,
        "tool_error_count": len(errors),
        "tool_errors": [
            {"level": bounded_text(item.get("level"), 20), "type": bounded_text(_error_type(item), 80)}
            for item in errors[:20]
        ],
        "reported_tool_version": reported_version or None,
    }
    return findings, summary


def _error_type(error: dict[str, Any]) -> str:
    value = error.get("type")
    if isinstance(value, list) and value:
        value = value[0]
    return str(value or "")


# ---------------------------------------------------------------------------
# dotnet list package --vulnerable --include-transitive --format json
# (schema: NuGet.Client ListPackageJsonRenderer, output version 1)
# ---------------------------------------------------------------------------

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def dotnet_advisory_id(url: str) -> str:
    """GHSA or CVE id found in the advisory URL the tool printed; otherwise the URL itself."""

    match = _GHSA_RE.search(url)
    if match:
        return "GHSA-" + match.group(0)[5:].lower()
    match = _CVE_RE.search(url)
    if match:
        return match.group(0).upper()
    return bounded_text(url, 300) or "unknown-advisory"


def _parse_dotnet_vulnerable(raw: Any, *, tool_name: str, tool_version: str, target_root: str | None):
    if not isinstance(raw, dict) or not isinstance(raw.get("projects"), list):
        raise ToolImportError("dotnet list package content must be a --format json report with a projects array")
    report_version = raw.get("version")
    if report_version != 1:
        raise ToolImportError(
            f"unsupported dotnet list package output version {bounded_text(report_version, 20)!r}; expected 1"
        )
    if "--vulnerable" not in str(raw.get("parameters") or ""):
        raise ToolImportError("dotnet list package content was not produced with --vulnerable")
    tool = tool_name or "dotnet list package"
    problems = [item for item in raw.get("problems") or [] if isinstance(item, dict)]
    merged: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    projects: list[str] = []
    package_count = 0
    for project in raw["projects"]:
        if not isinstance(project, dict):
            continue
        manifest = _relative(project.get("path"), target_root)
        projects.append(manifest or "(unknown project)")
        for framework in project.get("frameworks") or []:
            if not isinstance(framework, dict):
                continue
            target_framework = bounded_text(framework.get("framework"), 60)
            for key, direct in (("topLevelPackages", True), ("transitivePackages", False)):
                for package in framework.get(key) or []:
                    if not isinstance(package, dict):
                        continue
                    package_count += 1
                    name = str(package.get("id") or "unknown-package")
                    version = str(package.get("resolvedVersion") or "")
                    for vulnerability in package.get("vulnerabilities") or []:
                        if not isinstance(vulnerability, dict):
                            continue
                        url = str(vulnerability.get("advisoryurl") or "")
                        advisory_id = dotnet_advisory_id(url)
                        severity = str(vulnerability.get("severity") or "unknown").strip().lower()
                        entry = merged.setdefault(
                            (manifest, name, version, advisory_id),
                            {
                                "severity": severity,
                                "url": url,
                                "direct": direct,
                                "requested": str(package.get("requestedVersion") or ""),
                                "auto": bool(package.get("autoReferenced")),
                                "frameworks": [],
                            },
                        )
                        entry["direct"] = entry["direct"] or direct
                        if target_framework and target_framework not in entry["frameworks"]:
                            entry["frameworks"].append(target_framework)
    findings: list[dict[str, Any]] = []
    for (manifest, name, version, advisory_id), entry in sorted(merged.items()):
        findings.append(
            _component_finding(
                tool=tool,
                tool_version=tool_version,
                ecosystem="nuget",
                component=name,
                version=version,
                advisory_id=advisory_id,
                aliases=[entry["url"]] if entry["url"] else [],
                title="",
                description=(
                    f"dotnet list package reports {advisory_id} for {name} {version}"
                    f" ({entry['severity']} severity). The tool output carries no further advisory details."
                ),
                severity=entry["severity"],
                cwes=[],
                manifest_path=manifest,
                extra={
                    "is_direct": entry["direct"],
                    "requested_version": entry["requested"],
                    "auto_referenced": entry["auto"],
                    "target_frameworks": entry["frameworks"][:20],
                    "installed_version_known": bool(version),
                },
            )
        )
    summary = {
        "targets": sorted(set(projects)),
        "files_scanned": len(set(projects)) or None,
        "rule_count": None,
        "package_count": package_count,
        "report_version": report_version,
        "problems": [
            {"level": bounded_text(item.get("level"), 20), "text": bounded_text(item.get("text"), 300)}
            for item in problems[:20]
        ],
    }
    return findings, summary


# ---------------------------------------------------------------------------
# Checkov JSON (checkov -o json; one report object, or a list with one per framework)
# ---------------------------------------------------------------------------

_CHECKOV_SKIPPED_FRAMEWORKS = frozenset({"sca_package", "sca_image"})


def _parse_checkov(raw: Any, *, tool_name: str, tool_version: str, target_root: str | None):
    reports = _checkov_reports(raw)
    if not reports or not all(isinstance(report.get("results"), dict) and "check_type" in report for report in reports):
        if isinstance(raw, list) and not raw:
            reports = []
        else:
            raise ToolImportError("Checkov content must be `checkov -o json` output (check_type and results)")
    tool = tool_name or "checkov"
    reported_version = ""
    findings: list[dict[str, Any]] = []
    frameworks: list[str] = []
    skipped = {"suppressed": 0, "unsupported_framework": 0}
    passed = failed = 0
    for report in reports:
        framework = str(report.get("check_type") or "").lower()
        summary_block = report.get("summary") if isinstance(report.get("summary"), dict) else {}
        reported_version = reported_version or bounded_text(summary_block.get("checkov_version"), 100)
        passed += _int_or_zero(summary_block.get("passed"))
        failed += _int_or_zero(summary_block.get("failed"))
        results = report["results"]
        skipped["suppressed"] += len(results.get("skipped_checks") or [])
        if framework in _CHECKOV_SKIPPED_FRAMEWORKS:
            skipped["unsupported_framework"] += len(results.get("failed_checks") or [])
            continue
        frameworks.append(framework)
        version = reported_version or tool_version
        for record in results.get("failed_checks") or []:
            if not isinstance(record, dict):
                continue
            check_result = record.get("check_result") if isinstance(record.get("check_result"), dict) else {}
            if str(check_result.get("result") or "FAILED").upper() != "FAILED":
                continue
            rule_id = str(record.get("check_id") or "unknown-check")
            path = _relative(record.get("file_path") or record.get("file_abs_path"), target_root)
            line_range = record.get("file_line_range") if isinstance(record.get("file_line_range"), list) else []
            start = _int_or_zero(line_range[0]) if line_range else 0
            end = (_int_or_zero(line_range[1]) if len(line_range) > 1 else 0) or start
            severity = str(record.get("severity") or "unknown").strip().lower()
            name = bounded_text(record.get("check_name") or rule_id, 200)
            if framework == "secrets":
                findings.append(
                    _secret_finding(
                        tool=tool,
                        tool_version=version,
                        rule_id=rule_id,
                        description=name,
                        path=path,
                        start=start,
                        end=end,
                        severity=severity,
                        extra={"framework": framework},
                    )
                )
                continue
            findings.append(
                _iac_finding(
                    tool=tool,
                    tool_version=version,
                    rule_id=rule_id,
                    title=name,
                    message=bounded_text(record.get("short_description") or record.get("description") or name, 2000),
                    description=bounded_text(
                        record.get("description") or record.get("short_description") or name, 4000
                    ),
                    resolution=bounded_text(record.get("guideline"), 500),
                    path=path,
                    start=start,
                    end=end,
                    severity=severity,
                    extra={
                        "framework": framework,
                        "resource": bounded_text(record.get("resource"), 300),
                        "guideline": bounded_text(record.get("guideline"), 500),
                    },
                )
            )
    summary = {
        "frameworks": sorted(set(frameworks)),
        "rule_count": (passed + failed) or None,
        "files_scanned": None,
        "skipped": skipped,
        "reported_tool_version": reported_version or None,
    }
    return findings, summary


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def parse_tool_output(
    input_format: str,
    raw: Any,
    *,
    category: str | None,
    tool_name: str | None,
    tool_version: str | None,
    catalog: AsvsCatalog,
    known_cwe_ids: frozenset[str],
    target: str | None = None,
) -> ToolParseResult:
    """Sanitize, parse and normalize one tool output. Raises ``ToolImportError`` on malformed content."""

    if input_format not in INPUT_FORMATS:
        raise ToolImportError(f"unsupported input format {input_format!r}")
    category = category if category in CATEGORIES else DEFAULT_CATEGORY.get(input_format, "other")
    tool_name = bounded_text(tool_name, 100)
    tool_version = bounded_text(tool_version, 100)
    target_root = target if isinstance(target, str) and _is_absolute_root(target.strip().replace("\\", "/")) else None
    if target_root is None and input_format in _PATH_FORMATS and isinstance(target, str):
        label = target.strip().strip("/")
        if label and label != "." and "/" not in label and "\\" not in label:
            target_root = _LABEL_PREFIX + label
    sanitized, removed = sanitize_tool_raw(input_format, raw, category=category)
    common = {"tool_name": tool_name, "tool_version": tool_version, "target_root": target_root}
    if input_format == "sarif":
        findings, summary = _parse_sarif(sanitized, category=category, **common)
    elif input_format == "cyclonedx":
        manifest = _relative(target, target_root) if target and not target_root else ""
        findings, summary = _parse_cyclonedx(sanitized, manifest_path=manifest, **common)
    elif input_format == "osv-scanner":
        findings, summary = _parse_osv(sanitized, **common)
    elif input_format == "gitleaks":
        findings, summary = _parse_gitleaks(sanitized, **common)
    elif input_format == "trivy":
        findings, summary = _parse_trivy(sanitized, category=category, **common)
    elif input_format == "semgrep":
        findings, summary = _parse_semgrep(sanitized, category=category, **common)
    elif input_format == "dotnet-vulnerable":
        findings, summary = _parse_dotnet_vulnerable(sanitized, **common)
    elif input_format == "checkov":
        findings, summary = _parse_checkov(sanitized, **common)
    else:
        findings, summary = _parse_npm_audit(sanitized, target=target if not target_root else None, **common)

    # A version printed in the output itself is the one that produced it.
    reported_version = summary.pop("reported_tool_version", None)
    if reported_version and tool_version and reported_version != tool_version:
        summary["declared_tool_version"] = tool_version
    tool_version = reported_version or tool_version

    truncated = len(findings) > MAX_FINDINGS_PER_RUN
    normalized: list[dict[str, Any]] = []
    for finding in findings[:MAX_FINDINGS_PER_RUN]:
        original = mask_values(finding.pop("original", {}), removed)
        original.setdefault("tool_version", tool_version)
        original["stable_id"] = stable_finding_id(finding, original)
        contract, notes = coerce_contract_finding(mask_values(finding, removed), catalog=catalog)
        # Tool findings keep their explicit verification hint and class; the
        # contract coercion only bounds and validates them.
        contract["original"] = bounded_original(original)
        if notes:
            contract["normalization_notes"] = notes
        contract["cwe_status"] = cwe_status(contract["cwe"], known=known_cwe_ids)
        normalized.append(contract)
    summary = {
        "tool": tool_name or None,
        "tool_version": tool_version or None,
        "input_format": input_format,
        "category": category,
        **summary,
        "finding_count": len(normalized),
        "findings_total": len(findings),
        "truncated": truncated,
        "secret_fields_removed": bool(removed),
    }
    return ToolParseResult(findings=normalized, summary=mask_values(summary, removed))


def stable_finding_id(finding: dict[str, Any], original: dict[str, Any]) -> str:
    """A deterministic dedupe key: the same tool result in a later run keeps the same id.

    Built from the rule or advisory, the component and version, the repository-relative
    file, the line (for results tied to a line) and the resource or commit; never from the
    tool, its version, severity or any secret value.
    """

    category = str(original.get("category") or "")
    line = finding.get("line") if category in {"sast", "secrets", "iac", "other"} else 0
    parts = [
        category,
        str(original.get("rule_id") or ""),
        str(original.get("advisory_id") or ""),
        str(original.get("component") or "").casefold(),
        str(original.get("version") or ""),
        str(finding.get("file_path") or ""),
        str(line or 0),
        str(original.get("resource") or ""),
        str(original.get("commit") or ""),
    ]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:32]


def tool_finding_identity(finding: dict[str, Any]) -> dict[str, str]:
    """Rule id, component, version and advisory used for fingerprints and blocking."""

    original = finding.get("original") if isinstance(finding.get("original"), dict) else {}
    return {
        "rule_id": str(original.get("rule_id") or ""),
        "component": str(original.get("component") or ""),
        "version": str(original.get("version") or ""),
        "advisory_id": str(original.get("advisory_id") or ""),
    }


def load_raw_json(content: Any) -> Any:
    """Accept already-parsed JSON or a JSON string (bounded by ``MAX_RAW_BYTES``)."""

    if isinstance(content, dict | list):
        return content
    if isinstance(content, bytes):
        if len(content) > MAX_RAW_BYTES:
            raise ToolImportError("tool output exceeds the 10 MiB limit")
        content = content.decode("utf-8", errors="replace")
    if isinstance(content, str):
        if len(content.encode("utf-8")) > MAX_RAW_BYTES:
            raise ToolImportError("tool output exceeds the 10 MiB limit")
        try:
            return json.loads(content)
        except json.JSONDecodeError as exc:
            raise ToolImportError(f"tool output is not valid JSON: {exc.msg}") from exc
    raise ToolImportError("tool output must be JSON")


__all__ = [
    "CATEGORIES",
    "INPUT_FORMATS",
    "MAX_RAW_BYTES",
    "ToolImportError",
    "ToolParseResult",
    "iter_npm_audit_advisories",
    "load_raw_json",
    "mask_values",
    "normalize_cwe",
    "npm_advisory_id",
    "npm_manifest_path",
    "osv_affected_ranges",
    "dotnet_advisory_id",
    "parse_tool_output",
    "stable_finding_id",
    "sanitize_tool_raw",
    "tool_finding_identity",
]
