"""Independent verification of assessment findings by a second model (pure helpers).

A verification run asks a second model, chosen by the operator, to validate
selected canonical findings of a completed assessment again, with the same
validation prompt and output contract as the assessment's own validation
stage. Its results are a second opinion: they are stored in
``workflows.assessment_finding_verifications`` and in the report under the
separate ``verifications`` key, and never change the primary verdict,
severity, rank, impact level or report findings.

Agreement of one result with the primary verdict:

* ``agree``: the second model returned the same verdict;
* ``inconclusive``: the second model could not decide (its verdict is
  ``inconclusive`` while the primary one is not);
* ``disagree``: any other verdict. A disagreement is ``major`` when one side
  says ``false_positive`` and the other does not.

The run's database rows, the scheduling and the model call live in
``verification_store`` and ``verification_runner``.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .severity import LEVELS
from .validation import VERDICTS

RUN_STATUSES = ("pending", "running", "completed", "stopped", "failed")
ACTIVE_RUN_STATUSES = ("pending", "running")
JOB_STATUSES = ("pending", "running", "completed", "failed", "refused", "skipped")
OPEN_JOB_STATUSES = ("pending", "running")
AGREEMENTS = ("agree", "disagree", "inconclusive")
# What a run verifies when the request names no filter: canonical findings at these levels
# whose primary verdict says the weakness may be real.
DEFAULT_IMPACT_LEVELS = ("critical", "high")
DEFAULT_VERDICTS = ("confirmed", "needs_human", "needs_runtime", "inconclusive")
UNRATED_LEVEL = "unrated"
FILTER_LEVELS = (*LEVELS, UNRATED_LEVEL)
DEFAULT_MAX_JOBS = 100
MAX_JOBS = 1000
REPORT_KEY = "verifications"
# Report entries are bounded; the API lists every result.
MAX_REPORT_FINDINGS = 5000


def agreement(original_verdict: str | None, second_verdict: str | None) -> str | None:
    """Agreement of a second-opinion verdict with the primary one (``None`` while there is no second verdict)."""

    if second_verdict not in VERDICTS:
        return None
    if second_verdict == original_verdict:
        return "agree"
    if second_verdict == "inconclusive":
        return "inconclusive"
    return "disagree"


def is_major_disagreement(original_verdict: str | None, second_verdict: str | None) -> bool:
    """One side says the finding is a false positive and the other says it is (or may be) real."""

    if agreement(original_verdict, second_verdict) != "disagree":
        return False
    return (original_verdict == "false_positive") != (second_verdict == "false_positive")


def normalize_filter(raw: Any) -> dict[str, list[str]]:
    """The stored run filter with unknown values removed and defaults applied for missing keys."""

    value = raw if isinstance(raw, dict) else {}

    def pick(key: str, allowed: Iterable[str], default: Iterable[str]) -> list[str]:
        items = value.get(key)
        if not isinstance(items, list):
            return list(default)
        allowed_set = set(allowed)
        return [item for item in dict.fromkeys(str(entry) for entry in items) if item in allowed_set]

    return {
        "impact_levels": pick("impact_levels", FILTER_LEVELS, DEFAULT_IMPACT_LEVELS),
        "verdicts": pick("verdicts", VERDICTS, DEFAULT_VERDICTS),
    }


def _bump(counter: dict[str, int], key: str | None) -> None:
    name = key or "none"
    counter[name] = counter.get(name, 0) + 1


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Run-level counts: by job status, by agreement and, per impact level, by agreement."""

    by_status: dict[str, int] = {status: 0 for status in JOB_STATUSES}
    by_agreement: dict[str, int] = {name: 0 for name in AGREEMENTS}
    by_level: dict[str, dict[str, int]] = {}
    by_second_verdict: dict[str, int] = {}
    major = 0
    for row in rows:
        status = str(row.get("status") or "pending")
        by_status[status] = by_status.get(status, 0) + 1
        level = row.get("original_impact_level") or UNRATED_LEVEL
        level_counts = by_level.setdefault(level, {"total": 0, **{name: 0 for name in AGREEMENTS}})
        level_counts["total"] += 1
        value = row.get("agreement")
        if status == "completed" and value in AGREEMENTS:
            by_agreement[value] += 1
            level_counts[value] += 1
            _bump(by_second_verdict, row.get("verdict"))
            if is_major_disagreement(row.get("original_verdict"), row.get("verdict")):
                major += 1
    return {
        "total": len(rows),
        "by_status": by_status,
        "by_agreement": by_agreement,
        "major_disagreements": major,
        "by_second_verdict": by_second_verdict,
        "by_level": {level: by_level[level] for level in FILTER_LEVELS if level in by_level},
        "open": by_status.get("pending", 0) + by_status.get("running", 0),
    }


def finding_entry(row: dict[str, Any]) -> dict[str, Any]:
    """One result for the report: ids, verdicts and agreement only (no finding text)."""

    validation = row.get("validation") if isinstance(row.get("validation"), dict) else {}
    return {
        "finding_id": int(row["finding_id"]),
        "run_id": int(row["run_id"]),
        "status": row.get("status"),
        "original_verdict": row.get("original_verdict"),
        "original_impact_level": row.get("original_impact_level"),
        "second_verdict": row.get("verdict"),
        "second_verdict_reason": validation.get("verdict_reason"),
        "second_cwe": validation.get("cwe"),
        "cwe_matches": (validation.get("cwe") == row.get("original_cwe")) if validation.get("cwe") else None,
        "agreement": row.get("agreement"),
        "major_disagreement": is_major_disagreement(row.get("original_verdict"), row.get("verdict")),
    }


def run_entry(run: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "id": int(run["id"]),
        "status": run.get("status"),
        "model_provider": run.get("model_provider"),
        "model": run.get("model"),
        "harness": run.get("harness"),
        "thinking_effort": run.get("thinking_effort"),
        "access_program": run.get("access_program"),
        "filter": normalize_filter(run.get("filter")),
        "max_jobs": run.get("max_jobs"),
        "planned": run.get("planned_count"),
        "error": run.get("error"),
        "created_at": _iso(run.get("created_at")),
        "started_at": _iso(run.get("started_at")),
        "completed_at": _iso(run.get("completed_at")),
        "summary": summarize(rows),
    }


def _iso(value: Any) -> Any:
    return value.isoformat() if hasattr(value, "isoformat") else value


def report_section(
    runs: list[dict[str, Any]], rows: list[dict[str, Any]], *, generated_at: str | None = None
) -> dict[str, Any]:
    """``report.verifications``: every run with its summary, and the finished results (bounded)."""

    by_run: dict[int, list[dict[str, Any]]] = {}
    for row in rows:
        by_run.setdefault(int(row["run_id"]), []).append(row)
    finished = [row for row in rows if row.get("status") not in OPEN_JOB_STATUSES]
    finished.sort(key=lambda row: (int(row["run_id"]), int(row["finding_id"])))
    return {
        "note": (
            "Second opinions from independent verification runs. They do not change the verdicts, severities, "
            "ranks or impact levels reported above."
        ),
        "generated_at": generated_at,
        "runs": [run_entry(run, by_run.get(int(run["id"]), [])) for run in sorted(runs, key=lambda r: int(r["id"]))],
        "findings": [finding_entry(row) for row in finished[:MAX_REPORT_FINDINGS]],
        "findings_truncated": len(finished) > MAX_REPORT_FINDINGS,
    }
