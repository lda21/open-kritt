"""Normalize member-scan findings and tool findings to the structured finding contract.

Contract (brief section B): every field below is present in a normalized finding.
Workflows that already emit the contract pass through (values are still
type-checked and bounded). Legacy outputs, such as entrypoint-flow findings with
``explanation``/``file_path``/``line``/``trigger_flow``/``vulnerability_type``,
are mapped with conservative defaults: ``finding_class`` ``vulnerability``, CWE
``CWE-unknown``, confidence ``medium`` and evidence from ``file_path:line``.
``trigger_flow`` keeps its shape: an array of hops (newer workflows) or text
(older workflows). The untouched source answer is kept under ``original``.
"""

from __future__ import annotations

import json
from typing import Any

from .catalog import CWE_UNKNOWN, AsvsCatalog, cwe_status, is_well_formed_cwe, normalize_cwe, validate_requirement_ids
from .paths import display_relative_path

FINDING_CLASSES = ("vulnerability", "missing_control", "insecure_configuration", "vulnerable_component")
CONFIDENCE_LEVELS = ("high", "medium", "low")
VERIFICATION_NEEDED = ("none", "runtime", "human", "tool")
CONTRACT_FIELDS = (
    "title",
    "summary",
    "finding_class",
    "vulnerability_type",
    "cwe",
    "asvs_requirements",
    "file_path",
    "line",
    "evidence_locations",
    "explanation",
    "attack_scenario",
    "preconditions",
    "assumptions",
    "malicious_actor",
    "malicious_input_example",
    "trigger_flow",
    "confidence",
    "verification_needed",
    "recommendation",
)
LIST_FIELDS = ("asvs_requirements", "evidence_locations", "preconditions", "assumptions")
TEXT_LIMIT = 8000
TITLE_LIMIT = 300
LIST_LIMIT = 100
LIST_ITEM_LIMIT = 1000
ORIGINAL_LIMIT = 64 * 1024


def bounded_text(value: Any, limit: int = TEXT_LIMIT) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    elif isinstance(value, bool | int | float):
        text = str(value)
    else:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    text = text.replace("\x00", "").strip()
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def bounded_list(value: Any, *, item_limit: int = LIST_ITEM_LIMIT, max_items: int = LIST_LIMIT) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, list | tuple) else [value]
    out: list[str] = []
    for item in items:
        text = bounded_text(item, item_limit)
        if text and text not in out:
            out.append(text)
        if len(out) >= max_items:
            break
    return out


def bounded_flow(value: Any) -> str | list[str]:
    """``trigger_flow`` is an ordered list of hops in newer workflows and free text in older ones; keep the shape."""

    if isinstance(value, list | tuple):
        return bounded_list(value, max_items=50)
    return bounded_text(value)


def flow_text(value: Any) -> str:
    """Render a ``trigger_flow`` of either shape as text."""

    if isinstance(value, list | tuple):
        return " -> ".join(bounded_list(value, max_items=50))
    return bounded_text(value)


def _line(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    try:
        number = int(float(value))
    except (TypeError, ValueError):
        return 0
    return number if 0 <= number <= 10_000_000 else 0


def bounded_original(value: Any) -> Any:
    """Keep the original answer unless it is unreasonably large."""

    try:
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return {"unserializable": True}
    if len(encoded) <= ORIGINAL_LIMIT:
        return json.loads(encoded)
    return {"truncated": True, "preview": encoded[: ORIGINAL_LIMIT // 4]}


def is_contract_finding(answer: Any) -> bool:
    return isinstance(answer, dict) and all(field in answer for field in CONTRACT_FIELDS)


def _title_from(answer: dict[str, Any], file_path: str) -> str:
    title = bounded_text(answer.get("title"), TITLE_LIMIT)
    if title:
        return title
    vulnerability_type = bounded_text(answer.get("vulnerability_type"), 120)
    if vulnerability_type and file_path:
        return bounded_text(f"{vulnerability_type} in {file_path}", TITLE_LIMIT)
    summary = bounded_text(answer.get("summary"), TITLE_LIMIT)
    if summary:
        return summary.split(". ")[0][:TITLE_LIMIT]
    return vulnerability_type or "Untitled finding"


def coerce_contract_finding(answer: dict[str, Any], *, catalog: AsvsCatalog) -> tuple[dict[str, Any], list[str]]:
    """Return a normalized contract finding plus human-readable normalization notes."""

    notes: list[str] = []
    file_path = display_relative_path(answer.get("file_path"))
    line = _line(answer.get("line"))

    finding_class = str(answer.get("finding_class") or "").strip()
    if finding_class not in FINDING_CLASSES:
        if finding_class:
            notes.append(f"finding_class {finding_class!r} is not a contract value; defaulted to vulnerability")
        finding_class = "vulnerability"

    raw_cwe = answer.get("cwe")
    if is_well_formed_cwe(raw_cwe):
        cwe = raw_cwe
    else:
        cwe = normalize_cwe(raw_cwe) or CWE_UNKNOWN
        if raw_cwe not in (None, "") and cwe == CWE_UNKNOWN:
            notes.append("cwe was not a recognizable CWE identifier; defaulted to CWE-unknown")

    asvs_valid, asvs_invalid = validate_requirement_ids(
        bounded_list(answer.get("asvs_requirements"), item_limit=32), catalog
    )
    if asvs_invalid:
        notes.append(f"dropped unknown ASVS requirement identifiers: {', '.join(asvs_invalid[:20])}")

    evidence = bounded_list(answer.get("evidence_locations"))
    if not evidence and file_path:
        evidence = [f"{file_path}:{line}" if line > 0 else file_path]

    confidence = str(answer.get("confidence") or "").strip().lower()
    if confidence not in CONFIDENCE_LEVELS:
        confidence = "medium"
    verification_needed = str(answer.get("verification_needed") or "").strip().lower()
    if verification_needed not in VERIFICATION_NEEDED:
        verification_needed = "human"

    finding = {
        "title": _title_from(answer, file_path),
        "summary": bounded_text(answer.get("summary")) or bounded_text(answer.get("explanation"), 1000),
        "finding_class": finding_class,
        "vulnerability_type": bounded_text(answer.get("vulnerability_type"), 200) or "unspecified",
        "cwe": cwe,
        "asvs_requirements": asvs_valid,
        "file_path": file_path,
        "line": line,
        "evidence_locations": evidence,
        "explanation": bounded_text(answer.get("explanation")),
        "attack_scenario": bounded_text(answer.get("attack_scenario")),
        "preconditions": bounded_list(answer.get("preconditions")),
        "assumptions": bounded_list(answer.get("assumptions")),
        "malicious_actor": bounded_text(answer.get("malicious_actor"), 1000),
        "malicious_input_example": bounded_text(answer.get("malicious_input_example"), 4000) or "not applicable",
        "trigger_flow": bounded_flow(answer.get("trigger_flow")),
        "confidence": confidence,
        "verification_needed": verification_needed,
        "recommendation": bounded_text(answer.get("recommendation")),
    }
    return finding, notes


def normalize_scan_finding(
    vulnerability: dict[str, Any],
    *,
    catalog: AsvsCatalog,
    known_cwe_ids: frozenset[str],
    workflow_name: str | None = None,
) -> dict[str, Any]:
    """Map one member-scan vulnerability row to an assessment finding record (no DB ids)."""

    answer = vulnerability.get("json_answer") if isinstance(vulnerability.get("json_answer"), dict) else {}
    finding, notes = coerce_contract_finding(answer, catalog=catalog)
    if not is_contract_finding(answer):
        notes.insert(0, "legacy finding mapped to the structured contract with default values")
    finding["original"] = bounded_original(answer)
    if notes:
        finding["normalization_notes"] = notes
    return {
        "source_kind": "scan_finding",
        "source_scan_id": _optional_int(vulnerability.get("scan_id")),
        "source_vulnerability_id": _optional_int(vulnerability.get("id")),
        "source_workflow_id": _optional_int(vulnerability.get("workflow_id")),
        "source_workflow_name": workflow_name,
        "source_tool_run_id": None,
        "finding": finding,
        "cwe": finding["cwe"],
        "cwe_status": cwe_status(finding["cwe"], known=known_cwe_ids),
        "asvs_requirements": list(finding["asvs_requirements"]),
        "finding_class": finding["finding_class"],
    }


def _optional_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def is_collectable(vulnerability: dict[str, Any]) -> bool:
    """Canonical findings only; rows a scan never de-duplicated are kept rather than lost."""

    return vulnerability.get("dedupe_is_canonical") is not False
