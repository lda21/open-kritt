"""Analysis completeness of the member scans.

An assessment is only as complete as the scans it combines. A scan can finish
while some of its analysis units failed, were refused by the model provider or
never started (for example after its job limit). This module records, per
member scan, whether its analysis is ``complete``, ``incomplete`` or
``unknown`` and lists the units that were not analysed, so the report never
reads as full coverage when it is not.

Two sources are combined:

* what the scan itself reports (``incomplete_units`` and ``analysis_complete``,
  read only by :func:`reported_analysis_completeness`). Absent keys mean the
  scan does not say, which is UNKNOWN, never complete;
* what can be derived from existing scan data: analysis steps whose every
  attempt failed or was refused, a scan status other than ``completed`` and a
  job limit that stopped the scan.

The report section is deliberately conservative: when any member scan is
incomplete or unknown, the assurance statement is withheld and ASVS ``pass`` or
``not applicable`` decisions carry an explicit caveat. Even complete coverage
only means the automated static analysis ran to completion; it is never, on its
own, comprehensive security assurance.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from typing import Any

from .evidence import mask_secret_like_tokens
from .normalize import bounded_text

COMPLETENESS_VERSION = 1
SCAN_STATES = ("complete", "incomplete", "unknown")
UNIT_STATUSES = ("failed", "not_started", "refused")
UNIT_STATUS_LABELS = {"failed": "Failed", "not_started": "Not started", "refused": "Refused by provider"}
# Where the scan side may store its completeness report. Dedicated columns
# first, then the existing JSON columns of ``public.scans``. Only
# ``reported_analysis_completeness`` reads these.
REPORTED_COMPLETENESS_COLUMNS = (
    "analysis_completeness",
    "completeness",
    "reasoning",
    "extras",
    "configuration",
    "config",
)
REPORTED_COMPLETENESS_NESTED_KEY = "analysis_completeness"
CYBER_SAFETY_DIAGNOSTIC = "cyber_safety_blocked"
JOB_LIMIT_CODE = "job_limit_reached"
MAX_UNITS_PER_SCAN = 500
MAX_REPORT_UNITS = 1000
MAX_REASON_CHARS = 500
MAX_SCOPE_CHARS = 300
SCOPE_KEYS = ("scope", "unit_scope", "unit_id", "inventory_unit_id", "path", "file_path", "paths", "name", "title")

COMPLETE_NOTE = (
    "This only means the automated analysis ran to completion. Static analysis of one revision is not, on its own, "
    "comprehensive security assurance."
)


# ---------------------------------------------------------------------------
# Scan contract accessor (the only place that knows where the scan stores it)
# ---------------------------------------------------------------------------


def _as_mapping(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, str | bytes) and value:
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _reported_keys(container: dict[str, Any]) -> dict[str, Any] | None:
    for candidate in (container, _as_mapping(container.get(REPORTED_COMPLETENESS_NESTED_KEY))):
        if isinstance(candidate, dict) and ("incomplete_units" in candidate or "analysis_complete" in candidate):
            return candidate
    return None


def reported_analysis_completeness(scan: dict[str, Any]) -> dict[str, Any] | None:
    """What a scan row reports about its own analysis completeness, or ``None`` when it says nothing.

    Returns ``{"analysis_complete": bool | None, "incomplete_units": list | None, "source": str}``. A key the
    scan does not report is ``None`` (unknown), never a default of complete. Looks at top-level row keys (a
    dedicated column), then at :data:`REPORTED_COMPLETENESS_COLUMNS`, each either holding the keys directly or
    under ``analysis_completeness``.
    """

    candidates: list[tuple[str, dict[str, Any]]] = [("scan", scan)]
    for column in REPORTED_COMPLETENESS_COLUMNS:
        mapping = _as_mapping(scan.get(column))
        if mapping is not None:
            candidates.append((column, mapping))
    for source, container in candidates:
        found = _reported_keys(container)
        if found is None:
            continue
        complete = found.get("analysis_complete")
        units = found.get("incomplete_units")
        return {
            "analysis_complete": complete if isinstance(complete, bool) else None,
            "incomplete_units": list(units) if isinstance(units, list) else None,
            "source": source,
        }
    return None


# ---------------------------------------------------------------------------
# Units
# ---------------------------------------------------------------------------


def _text(value: Any, limit: int) -> str:
    return bounded_text(mask_secret_like_tokens(value if isinstance(value, str) else bounded_text(value, limit)), limit)


def normalize_unit(raw: Any, *, source: str, default_workflow: str | None = None) -> dict[str, Any] | None:
    """One unanalysed unit in the contract shape; ``None`` for an unusable entry."""

    if not isinstance(raw, dict):
        return None
    status = str(raw.get("status") or "").strip().lower()
    reason = _text(raw.get("reason"), MAX_REASON_CHARS)
    if status not in UNIT_STATUSES:
        reason = f"reported status {_text(status or 'missing', 40)}" + (f": {reason}" if reason else "")
        status = "failed"
    try:
        attempts = max(0, int(raw.get("attempts") or 0))
    except (TypeError, ValueError):
        attempts = 0
    unit_id = _text(raw.get("unit_id"), 200)
    scope = _text(raw.get("scope"), MAX_SCOPE_CHARS)
    if not unit_id and not scope:
        return None
    workflow = raw.get("workflow")
    return {
        "unit_id": unit_id or scope,
        "scope": scope or unit_id,
        "workflow": _text(workflow, 200) if workflow else default_workflow,
        "status": status,
        "reason": reason or "no reason recorded",
        "attempts": attempts,
        "source": source,
    }


def _scope_from_answer(answer: Any) -> str:
    mapping = _as_mapping(answer)
    if mapping is None:
        return ""
    for key in SCOPE_KEYS:
        value = mapping.get(key)
        if isinstance(value, list):
            value = ", ".join(str(item) for item in value[:10] if isinstance(item, str | int))
        if isinstance(value, str | int) and str(value).strip():
            return _text(str(value).strip(), MAX_SCOPE_CHARS)
    return ""


def derived_step_units(rows: Iterable[dict[str, Any]], *, default_workflow: str | None) -> list[dict[str, Any]]:
    """Units from analysis-step rows that never completed (see ``load_member_analysis_gaps``)."""

    units = []
    for row in rows:
        error = str(row.get("error") or "")
        refused = bool(row.get("refused")) or CYBER_SAFETY_DIAGNOSTIC in error
        step = row.get("step_name") or f"step {row.get('step_id')}"
        depth = row.get("step_depth")
        scope = _scope_from_answer(row.get("input_answer"))
        if not scope:
            scope = f"input {row.get('prev_table')} #{row.get('prev_id')}" if row.get("prev_id") else "workflow input"
        key = ":".join(str(row.get(name) if row.get(name) is not None else "-") for name in ("step_id", "prev_id"))
        if row.get("repeat_run") is not None:
            key += f":r{row.get('repeat_run')}"
        reason = error or f"analysis step ended {row.get('last_status') or 'without a result'}"
        unit = normalize_unit(
            {
                "unit_id": f"step:{key}",
                "scope": f"{step}{f' (depth {depth})' if depth is not None else ''}: {scope}",
                "workflow": row.get("workflow_name") or default_workflow,
                "status": "refused" if refused else "failed",
                "reason": reason,
                "attempts": int(row.get("attempts") or 0) or 1,
            },
            source="step_metadata",
            default_workflow=default_workflow,
        )
        if unit is not None:
            units.append(unit)
    return units


def _job_limit_unit(scan: dict[str, Any], workflow: str | None) -> dict[str, Any] | None:
    reasoning = _as_mapping(scan.get("reasoning")) or {}
    if reasoning.get("code") != JOB_LIMIT_CODE:
        return None
    limit = reasoning.get("limit", scan.get("job_limit"))
    used = reasoning.get("used", scan.get("jobs_started"))
    return normalize_unit(
        {
            "unit_id": "job-limit",
            "scope": "analysis units not started after the job limit (count unknown)",
            "workflow": workflow,
            "status": "not_started",
            "reason": f"the scan's job limit was reached ({used} of {limit} jobs started)",
            "attempts": 0,
        },
        source="scan_status",
        default_workflow=workflow,
    )


# ---------------------------------------------------------------------------
# Per scan (collect stage)
# ---------------------------------------------------------------------------


def scan_completeness(
    scan: dict[str, Any], *, workflow_name: str | None, step_gaps: Iterable[dict[str, Any]]
) -> dict[str, Any]:
    """Classify one member scan as complete, incomplete or unknown. Pure."""

    reported = reported_analysis_completeness(scan)
    units: list[dict[str, Any]] = []
    signals: list[str] = []
    if reported is not None:
        for raw in reported["incomplete_units"] or []:
            unit = normalize_unit(raw, source="scan_report", default_workflow=workflow_name)
            if unit is not None:
                units.append(unit)
        if reported["analysis_complete"] is False:
            signals.append("the scan reports that its analysis is not complete")
    derived = derived_step_units(step_gaps, default_workflow=workflow_name)
    if derived:
        signals.append(f"{len(derived)} analysis step(s) never completed")
    known = {(unit["unit_id"], unit["status"]) for unit in units}
    units.extend(unit for unit in derived if (unit["unit_id"], unit["status"]) not in known)
    limit_unit = _job_limit_unit(scan, workflow_name)
    if limit_unit is not None:
        signals.append("the scan's job limit was reached")
        # A scan that lists its not-started units (for example one finished with
        # ``job_limit_action: complete``) already names them; the placeholder is only
        # for scans that record the limit without the units.
        if not any(unit["status"] == "not_started" for unit in units):
            units.append(limit_unit)
    scan_status = scan.get("status")
    if scan_status != "completed":
        signals.append(f"the scan status is {scan_status or 'unknown'}, not completed")
    if units or signals:
        state = "incomplete"
    elif reported is not None and reported["analysis_complete"] is True:
        state = "complete"
    else:
        # Nothing reported, or an empty unit list without ``analysis_complete``: not established.
        state = "unknown"
    if state == "unknown":
        signals.append("the scan does not record whether every analysis unit completed")
    return {
        "scan_id": int(scan["id"]),
        "workflow": workflow_name,
        "scan_status": scan_status,
        "status": state,
        "reported": reported is not None,
        "reported_source": reported["source"] if reported else None,
        "analysis_complete": reported["analysis_complete"] if reported else None,
        "signals": signals,
        "unit_count": len(units),
        "units": units[:MAX_UNITS_PER_SCAN],
        "units_truncated": len(units) > MAX_UNITS_PER_SCAN,
    }


def launch_exclusions(configuration: Any) -> list[dict[str, Any]]:
    """Member scans the operator chose to proceed without (``configuration.launch.excluded``). Pure."""

    launch = configuration.get("launch") if isinstance(configuration, dict) else None
    entries = launch.get("excluded") if isinstance(launch, dict) else None
    return [entry for entry in entries if isinstance(entry, dict)] if isinstance(entries, list) else []


def excluded_scan_completeness(entry: dict[str, Any]) -> dict[str, Any] | None:
    """A completeness row for a workflow the assessment proceeded without: nothing of it was analysed. Pure."""

    try:
        scan_id = int(entry.get("scan_id"))
    except (TypeError, ValueError):
        return None
    workflow = _text(entry.get("workflow"), 200) or None
    scan_status = _text(entry.get("scan_status"), 40) or "unknown"
    label = workflow or f"scan #{scan_id}"
    reason = f"the operator proceeded without this scan (scan status {scan_status}); {label} was not analysed"
    return {
        "scan_id": scan_id,
        "workflow": workflow,
        "scan_status": scan_status,
        "status": "incomplete",
        "reported": False,
        "reported_source": None,
        "analysis_complete": False,
        "signals": [reason],
        "unit_count": 1,
        "units": [
            {
                "unit_id": f"workflow:{label}",
                "scope": f"entire workflow {label}",
                "workflow": workflow,
                "status": "not_started",
                "reason": reason,
                "attempts": 0,
                "source": "assessment_launch",
            }
        ],
        "units_truncated": False,
    }


def assessment_completeness(scans: list[dict[str, Any]]) -> dict[str, Any]:
    """The value persisted in the collect job output (``completeness``)."""

    return {"version": COMPLETENESS_VERSION, "scans": scans}


# ---------------------------------------------------------------------------
# Report section
# ---------------------------------------------------------------------------


def _ids(values: list[int]) -> str:
    return ", ".join(f"#{value}" for value in values)


def completeness_section(completeness: dict[str, Any] | None) -> dict[str, Any]:
    """The ``analysis_completeness`` report section. Pure."""

    scans = list((completeness or {}).get("scans") or [])
    incomplete = [int(scan["scan_id"]) for scan in scans if scan.get("status") == "incomplete"]
    unknown = [int(scan["scan_id"]) for scan in scans if scan.get("status") not in ("complete", "incomplete")]
    units: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    rows = []
    for scan in scans:
        scan_counts = Counter(unit.get("status") for unit in scan.get("units") or [])
        counts.update(scan_counts)
        rows.append(
            {
                "scan_id": scan.get("scan_id"),
                "workflow": scan.get("workflow"),
                "scan_status": scan.get("scan_status"),
                "status": scan.get("status") if scan.get("status") in SCAN_STATES else "unknown",
                "reported": bool(scan.get("reported")),
                "signals": list(scan.get("signals") or []),
                "unit_count": int(scan.get("unit_count") or 0),
                "unit_counts": {status: scan_counts.get(status, 0) for status in UNIT_STATUSES},
            }
        )
        units.extend({"scan_id": scan.get("scan_id"), **unit} for unit in scan.get("units") or [])
    total_units = sum(row["unit_count"] for row in rows)
    if not scans:
        status = "unknown"
        statement = (
            "Analysis coverage could NOT be established: no completeness information was recorded for the member scans."
        )
    elif incomplete or unknown:
        status = "incomplete" if incomplete else "unknown"
        parts = []
        if incomplete:
            parts.append(
                f"Analysis coverage is INCOMPLETE: {total_units} analysis unit(s) of scan(s) {_ids(incomplete)} "
                "failed, were refused by the model provider or were not started, so their scopes were not analysed."
            )
        if unknown:
            parts.append(
                f"Analysis coverage could NOT be established for scan(s) {_ids(unknown)}: they do not record whether "
                "every analysis unit completed."
            )
        parts.append(
            "Findings and requirement decisions do not cover these scopes, and no overall assurance statement is made."
        )
        statement = " ".join(parts)
    else:
        status = "complete"
        statement = f"Every member scan reports that all of its analysis units completed. {COMPLETE_NOTE}"
    caveat = None
    if status != "complete":
        caveat = (
            "Analysis coverage is incomplete or could not be established. A requirement marked pass or not "
            "applicable may depend on scopes that were not analysed; treat those decisions as unconfirmed for the "
            "scopes listed under Analysis completeness."
        )
    return {
        "status": status,
        "statement": statement,
        "requirement_caveat": caveat,
        "incomplete_scan_ids": incomplete,
        "unknown_scan_ids": unknown,
        "unit_counts": {key: counts.get(key, 0) for key in UNIT_STATUSES},
        "unit_count": total_units,
        "scans": rows,
        "units": units[:MAX_REPORT_UNITS],
        "units_truncated": len(units) > MAX_REPORT_UNITS
        or total_units > len(units)
        or any(scan.get("units_truncated") for scan in scans),
    }


def apply_completeness_to_assurance(assurance: dict[str, Any], section: dict[str, Any]) -> dict[str, Any]:
    """Withhold the assurance statement unless every member scan's analysis is complete. Pure."""

    out = {**assurance, "coverage_status": section["status"]}
    if section["status"] == "complete":
        return out
    scope = assurance.get("scope") or "the assessed standard"
    reason = (
        "analysis coverage is incomplete for scan(s) " + _ids(section["incomplete_scan_ids"])
        if section["incomplete_scan_ids"]
        else ""
    )
    if section["unknown_scan_ids"] or not section["scans"]:
        unknown = (
            "analysis coverage could not be established for scan(s) " + _ids(section["unknown_scan_ids"])
            if section["unknown_scan_ids"]
            else "analysis coverage could not be established for the member scans"
        )
        reason = f"{reason}; {unknown}" if reason else unknown
    statement = str(assurance.get("statement") or "")
    if assurance.get("established") or not statement.startswith("Comprehensive assurance is NOT established"):
        statement = f"Comprehensive assurance is NOT established for {scope}: analysis coverage is not complete."
    outcome = assurance.get("outcome")
    if not assurance.get("failing_requirements"):
        outcome = (
            "No applicable requirement fails in the analysed scope, but analysis coverage is incomplete or could not "
            f"be established, so conformance with {scope} is not shown."
        )
    out.update(
        established=False,
        meets_level=False,
        statement=statement,
        outcome=outcome,
        reasons=[reason, *list(assurance.get("reasons") or [])],
    )
    return out


def render_completeness_markdown(section: dict[str, Any], *, table) -> list[str]:
    """Markdown lines for the section; ``table`` is the report's own table helper."""

    lines = ["## Analysis completeness", "", f"**{section['statement']}**", ""]
    lines.extend(
        table(
            ["Scan", "Workflow", "Coverage", "Failed", "Refused", "Not started", "Notes"],
            [
                [
                    row.get("scan_id"),
                    row.get("workflow"),
                    row.get("status"),
                    row["unit_counts"]["failed"],
                    row["unit_counts"]["refused"],
                    row["unit_counts"]["not_started"],
                    "; ".join(row.get("signals") or []),
                ]
                for row in section.get("scans") or []
            ],
        )
    )
    units = section.get("units") or []
    if units:
        lines.extend([f"### Units not analysed ({section.get('unit_count', len(units))})", ""])
        lines.extend(
            table(
                ["Scan", "Workflow", "Scope", "Status", "Attempts", "Reason"],
                [
                    [
                        unit.get("scan_id"),
                        unit.get("workflow"),
                        unit.get("scope"),
                        UNIT_STATUS_LABELS.get(unit.get("status"), unit.get("status")),
                        unit.get("attempts"),
                        unit.get("reason"),
                    ]
                    for unit in units[:200]
                ],
            )
        )
        if section.get("units_truncated") or len(units) > 200:
            lines.extend(["_The list is truncated; see the report JSON or the member scans for every unit._", ""])
    return lines
