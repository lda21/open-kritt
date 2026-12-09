"""Integrity check of a refresh round (pure helpers).

A refresh round folds new findings into a completed assessment; it must leave every
decision taken before it as it was. At the start of a round (in the transaction of its
collect job, before the new findings are inserted) the processor records a snapshot of
each finding the assessment holds: whether it is ranked, its impact level, a hash of its
severity, its validation verdict and whether it is canonical. Before the report of the
round is stored, the findings are compared with the snapshot.

A finding of the snapshot that is not a legitimate target of the round must still exist
and keep its rank (the number may move: new findings are inserted into the order), its
impact level, its severity, its verdict and its dedupe decision. The legitimate targets
are the findings one of the round's own validation jobs targeted (validated again, so
their rank is dropped and decided again) and findings that were already a false
positive when the round started (a false positive is not ranked).

When the comparison finds a violation the round fails loudly and the previous report is
kept (see ``AssessmentProcessor._run_report``). An operator can acknowledge the failure with a
reason (``integrity.overridden``, written by the backend); the round then completes as long as
no violation count grew beyond what was acknowledged.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from typing import Any

SNAPSHOT_KEY = "integrity_snapshot"
SNAPSHOT_VERSION = 1
# Finding ids listed per violation kind in the stored result (the counts are always complete).
SAMPLE_SIZE = 20

# Snapshot row layout: [id, ranked, impact_level, severity_hash, validation_verdict, is_canonical].
_ID, _RANKED, _IMPACT, _SEVERITY, _VERDICT, _CANONICAL = range(6)


def severity_hash(value: Any) -> str | None:
    if value is None:
        return None
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def take_snapshot(records: Iterable[dict[str, Any]], *, round_number: int, taken_at: str) -> dict[str, Any]:
    rows = [
        [
            int(record["id"]),
            record.get("rank") is not None,
            record.get("impact_level"),
            severity_hash(record.get("severity")),
            record.get("validation_verdict"),
            record.get("is_canonical"),
        ]
        for record in records
    ]
    rows.sort(key=lambda row: row[_ID])
    return {"version": SNAPSHOT_VERSION, "round": int(round_number), "taken_at": taken_at, "findings": rows}


def check_integrity(
    snapshot: dict[str, Any] | None,
    records: Iterable[dict[str, Any]],
    *,
    targets: Iterable[int],
) -> dict[str, Any]:
    """Compare the findings now with ``snapshot``; ``targets`` are the round's validation targets.

    Returns ``{"checked", "passed", ...counts}``; the ``*_finding_ids`` lists hold at most
    ``SAMPLE_SIZE`` ids each. Without a snapshot (a round started by an engine that did not
    take one) nothing is checked and the result says so.
    """

    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("findings"), list):
        return {
            "checked": False,
            "passed": True,
            "reason": "no snapshot was taken when this refresh started (it started before the check existed)",
        }
    now = {int(record["id"]): record for record in records}
    target_ids = {int(value) for value in targets}
    violations: dict[str, list[int]] = {
        "disappeared": [],
        "lost_rank": [],
        "lost_severity": [],
        "lost_impact_level": [],
        "changed_severity": [],
        "changed_impact_level": [],
        "changed_verdict": [],
        "changed_canonical": [],
    }
    legit_changes: list[int] = []
    filled = 0
    ranked_before = 0
    for row in snapshot["findings"]:
        finding_id = int(row[_ID])
        was_ranked = bool(row[_RANKED])
        ranked_before += was_ranked
        record = now.get(finding_id)
        if record is None:
            violations["disappeared"].append(finding_id)
            continue
        is_ranked = record.get("rank") is not None
        impact = record.get("impact_level")
        severity = severity_hash(record.get("severity"))
        verdict = record.get("validation_verdict")
        if row[_CANONICAL] != record.get("is_canonical"):
            # Dedupe decisions taken before a refresh never change (only new findings are clustered).
            violations["changed_canonical"].append(finding_id)
        target = finding_id in target_ids
        if row[_VERDICT] != verdict and not target:
            violations["changed_verdict"].append(finding_id)
        if target or row[_VERDICT] == "false_positive":
            # Validated again by this round, or a false positive whose rank no longer holds: its
            # rank, level and severity are decided again (or dropped).
            if (was_ranked, row[_IMPACT], row[_SEVERITY]) != (is_ranked, impact, severity):
                legit_changes.append(finding_id)
            continue
        if was_ranked and not is_ranked:
            violations["lost_rank"].append(finding_id)
        if row[_SEVERITY] is not None and severity is None:
            violations["lost_severity"].append(finding_id)
        elif row[_SEVERITY] is not None and row[_SEVERITY] != severity:
            violations["changed_severity"].append(finding_id)
        if row[_IMPACT] is not None and impact is None:
            violations["lost_impact_level"].append(finding_id)
        elif row[_IMPACT] is not None and row[_IMPACT] != impact:
            violations["changed_impact_level"].append(finding_id)
        if (not was_ranked and is_ranked) or (row[_SEVERITY] is None and severity is not None):
            # Decided for the first time (a finding left unranked earlier): nothing was lost.
            filled += 1
    affected = sorted({finding_id for ids in violations.values() for finding_id in ids})
    result: dict[str, Any] = {
        "checked": True,
        "passed": not affected,
        "snapshot_taken_at": snapshot.get("taken_at"),
        "findings_before": len(snapshot["findings"]),
        "ranked_before": ranked_before,
        "findings_now": len(now),
        "ranked_now": sum(1 for record in now.values() if record.get("rank") is not None),
        "round_targets": len(target_ids),
        "changed_as_targets": len(legit_changes),
        "decided_for_the_first_time": filled,
        "violations": len(affected),
    }
    for kind, ids in violations.items():
        result[kind] = len(ids)
        if ids:
            result[f"{kind}_finding_ids"] = sorted(ids)[:SAMPLE_SIZE]
    return result


VIOLATION_KINDS = (
    "disappeared",
    "lost_rank",
    "lost_severity",
    "lost_impact_level",
    "changed_severity",
    "changed_impact_level",
    "changed_verdict",
    "changed_canonical",
)


def override_covers(override: Any, result: dict[str, Any]) -> bool:
    """Whether an operator's acknowledgement (``integrity.overridden``) covers a failed ``result``.

    The acknowledgement records the counts of the failure the operator saw. It covers a later
    check only when no count grew: a round that loses more than was acknowledged fails again.
    """

    if not isinstance(override, dict) or not isinstance(override.get("counts"), dict):
        return False
    counts = override["counts"]
    try:
        return all(
            int(result.get(kind) or 0) <= int(counts.get(kind) or 0) for kind in ("violations", *VIOLATION_KINDS)
        )
    except (TypeError, ValueError):
        return False


def failure_message(round_number: int, result: dict[str, Any]) -> str:
    """The assessment error of a failed check: what happened, what to do, then the counts as JSON."""

    counts = {
        key: result[key]
        for key in ("violations", "findings_before", "ranked_before", "ranked_now", *VIOLATION_KINDS)
        if key in result
    }
    return (
        f"refresh {round_number} integrity check failed: {result.get('violations', 0)} finding(s) decided before "
        "the refresh were changed or lost although the refresh did not target them; the report was not replaced "
        "(the previous report is kept). To recover, either restore the assessment's findings from a backup and "
        "retry, or acknowledge the loss with a reason (POST /api/assessments/<id>/refresh-integrity/acknowledge) "
        "so the round completes with the acknowledgement recorded in its report. "
        f"counts={json.dumps(counts, sort_keys=True)}"
    )
