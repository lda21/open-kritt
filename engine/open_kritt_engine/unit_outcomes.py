"""Accounting for analysis units that did not produce a result.

A *unit* is a workflow job bound to one upstream result row (for example one
verified inventory unit, one entrypoint or one flow). When such a job fails after
its retries, or the provider refuses it under a safety policy, the scan records
the unit and carries on instead of failing as a whole. Units that were never
started because the scan's job limit was reached are listed the same way.

The list is stored on the scan as ``reasoning.incomplete_units`` together with
``reasoning.analysis_complete`` and returned by the scan API. Each entry is::

    {"unit_id": str, "scope": str, "workflow": str | None,
     "status": "failed" | "not_started" | "refused", "reason": str, "attempts": int}

``analysis_complete`` is true only when the list is empty and every planned job
finished. A scan without the key predates this accounting: completeness unknown.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from .harnesses import HarnessError
from .schema import OutputValidationError

UNIT_FAILED_PHASE = "unit_failed"
UNIT_REFUSED_PHASE = "unit_refused"
ABANDONED_UNIT_PHASES = (UNIT_FAILED_PHASE, UNIT_REFUSED_PHASE)

STATUS_FAILED = "failed"
STATUS_REFUSED = "refused"
STATUS_NOT_STARTED = "not_started"

# Harness failures that concern one job's prompt or output, not the provider,
# account, model or engine configuration. Anything else (authentication, model
# access, quota, configuration, network or provider outages) would fail every
# other unit too, so it still fails the scan and can be resumed once fixed.
UNIT_LOCAL_HARNESS_FAILURES = frozenset(
    {
        "cyber_safety_blocked",
        "harness_failed",
        "invalid_output",
        "model_process_error",
        "provider_rejected",
        "timeout",
    }
)

REASON_MAX_CHARS = 1000
SCOPE_MAX_CHARS = 500
_LOCATIONS_LIMIT = 10


def abandoned_unit_phase(prev_id: int | None, error: BaseException | None) -> str | None:
    """Return the metadata phase for a unit job given up after its retries, or ``None``.

    Only jobs bound to one upstream row (``prev_id`` set) are units. Root jobs and
    consume-all batch jobs (inventory, completeness check) feed every later unit, so
    their failure still fails the scan.
    """

    if not prev_id or error is None:
        return None
    if isinstance(error, HarnessError):
        if error.code == "cyber_safety_blocked":
            return UNIT_REFUSED_PHASE
        return UNIT_FAILED_PHASE if error.code in UNIT_LOCAL_HARNESS_FAILURES else None
    if isinstance(error, OutputValidationError | ValueError):
        return UNIT_FAILED_PHASE
    return None


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, list | tuple):
        return ", ".join(part for part in (_text(item) for item in value[:_LOCATIONS_LIMIT]) if part)
    if isinstance(value, Mapping):
        return json.dumps(value, sort_keys=True, default=str)
    return str(value)


def _first(answer: Mapping[str, Any], keys: Iterable[str]) -> str:
    for key in keys:
        text = _text(answer.get(key))
        if text:
            return text
    return ""


def _first_suffix(answer: Mapping[str, Any], suffix: str) -> tuple[str, str]:
    for key in sorted(answer):
        if key.endswith(suffix):
            text = _text(answer.get(key))
            if text:
                return key, text
    return "", ""


def _bounded(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def describe_unit(
    answer: Any,
    *,
    step_name: str | None,
    step_id: int,
    prev_id: int,
    repeat_run: int = 1,
) -> tuple[str, str]:
    """Return a human-readable ``(unit_id, scope)`` for a unit job.

    Coverage workflows emit ``unit_id``/``unit_scope``/``unit_locations``; other
    workflows are described from their label, title, summary and file location fields.
    """

    answer = answer if isinstance(answer, Mapping) else {}
    step_label = step_name or f"step {step_id}"
    unit_id = _first(answer, ("unit_id", "inventory_unit_id")) or f"{step_label}#{prev_id}"
    if repeat_run > 1:
        unit_id = f"{unit_id} (run {repeat_run})"

    parts: list[str] = []
    declared_scope = _first(answer, ("unit_scope", "inventory_unit_scope"))
    if declared_scope:
        parts.append(declared_scope)
    locations = _first(answer, ("unit_locations", "inventory_unit_locations"))
    if locations:
        parts.append(f"locations: {locations}")
    if not parts:
        for suffix in ("_title", "_label", "_summary"):
            _key, text = _first_suffix(answer, suffix)
            if text:
                parts.append(text)
                break
        path_key, path = _first_suffix(answer, "file_path")
        if path:
            line = _text(answer.get(path_key[: -len("file_path")] + "line"))
            parts.append(f"{path}:{line}" if line else path)
    if not parts and answer:
        parts.append(json.dumps(answer, sort_keys=True, default=str))
    scope = "; ".join(parts) or f"input row {prev_id} of {step_label}"
    return _bounded(unit_id, SCOPE_MAX_CHARS), _bounded(scope, SCOPE_MAX_CHARS)


def failed_unit_entry(row: Mapping[str, Any], *, workflow_name: str | None, skipped: bool = False) -> dict[str, Any]:
    """Build one entry from a failed-unit metadata summary row (see ``Database.load_failed_unit_rows``)."""

    unit_id, scope = describe_unit(
        row.get("unit"),
        step_name=row.get("step_name"),
        step_id=int(row["step_id"]),
        prev_id=int(row.get("prev_id") or 0),
        repeat_run=int(row.get("repeat_run") or 1),
    )
    reason = str(row.get("error") or "").strip() or "The job failed without an error message."
    if skipped:
        reason = f"Skipped by configuration.skip_attempted_step_ids after a failed attempt. {reason}"
    return {
        "unit_id": unit_id,
        "scope": scope,
        "workflow": workflow_name,
        "status": STATUS_REFUSED if row.get("refused") else STATUS_FAILED,
        "reason": _bounded(reason, REASON_MAX_CHARS),
        "attempts": int(row.get("attempts") or 0),
    }


def not_started_entry(job, *, workflow_name: str | None, reason: str) -> dict[str, Any]:
    """Build one entry for a pending job that was never started."""

    step = job.step
    state = job.state
    if state.prev_id:
        unit_id, scope = describe_unit(
            state.output,
            step_name=step.name,
            step_id=step.id,
            prev_id=state.prev_id,
            repeat_run=state.repeat_run,
        )
    else:
        label = step.name or f"step {step.id}"
        unit_id = label if state.repeat_run <= 1 else f"{label} (run {state.repeat_run})"
        scope = f"whole-scan step at depth {step.depth}; the units it would have produced or checked are not known"
    return {
        "unit_id": unit_id,
        "scope": scope,
        "workflow": workflow_name,
        "status": STATUS_NOT_STARTED,
        "reason": reason,
        "attempts": 0,
        # Which workflow step the unit was waiting for, so its continuation can be estimated
        # (see the scan "continue" action); the unit itself is derived again from stored results.
        "step_id": step.id,
        "step_name": step.name,
        "depth": step.depth,
    }


def analysis_record(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """The keys merged into ``scans.reasoning`` when analysis ends."""

    return {"incomplete_units": entries, "analysis_complete": not entries}
