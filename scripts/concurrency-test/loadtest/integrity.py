"""Integrity diff: every started unit ends completed with a stored result, or is
recorded as failed/interrupted/not started; no unit is lost or run twice.

All functions are pure over query rows (see queries.integrity_*), so lost and
duplicated units can be tested with fixed rows.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable, Optional

from .stats import parse_ts

ACTIVE_SCAN_STATUSES = {"queued", "pending", "prewarming_cache", "running", "post_processing", "rate_limited"}
ACTIVE_ASSESSMENT_STATUSES = {"pending", "running"}
MAX_LISTED_PROBLEMS = 200


def _problem(kind: str, item: str, unit: str, detail: str = "") -> dict:
    return {"type": kind, "item": item, "unit": unit, "detail": detail}


def _unit_state(statuses: list) -> str:
    for status in ("completed", "running", "failed"):
        if status in statuses:
            return status
    if "interrupted" in statuses:
        return "interrupted"
    return statuses[-1] if statuses else "unknown"


def check_scan_units(
    scan: dict,
    step_jobs: Iterable[dict],
    post_jobs: Iterable[dict],
    step_results: Iterable[dict],
    vulnerabilities: Iterable[dict],
) -> dict:
    item = f"scan:{scan['item_id']}"
    item_status = scan.get("status")
    item_active = item_status in ACTIVE_SCAN_STATUSES
    problems: list = []
    counts: dict = defaultdict(int)

    def units_of(rows: Iterable[dict], label: str) -> dict:
        grouped: dict = defaultdict(list)
        for row in sorted(rows, key=lambda r: int(r["id"])):
            grouped[f"{label}:{row['unit_key']}"].append(row)
        return grouped

    steps = units_of(step_jobs, "step")
    posts = units_of(post_jobs, "post")
    completed_steps = {}
    for key, rows in [*steps.items(), *posts.items()]:
        statuses = [r["status"] for r in rows]
        state = _unit_state(statuses)
        counts[f"units_{state}"] += 1
        counts["units_started"] += 1
        counts["job_rows"] += len(rows)
        completed = [r for r in rows if r["status"] == "completed"]
        if len(completed) > 1:
            problems.append(_problem("duplicate_completed", item, key, f"{len(completed)} completed jobs"))
        if completed:
            first_done = min(parse_ts(r["updated_at"]) or 0.0 for r in completed)
            later = [r for r in rows if (parse_ts(r["started_at"]) or 0.0) > first_done]
            if later:
                problems.append(_problem("rerun_after_completion", item, key, f"{len(later)} job(s) started later"))
            if key.startswith("step:"):
                completed_steps[key[len("step:") :]] = completed
        if state == "running" and not item_active:
            problems.append(_problem("lost_running", item, key, f"job still running while scan is {item_status}"))
        if state == "interrupted" and item_status == "completed":
            problems.append(_problem("lost_interrupted", item, key, "interrupted and never completed"))
        for row in rows:
            if row.get("invalid_output"):
                problems.append(_problem("invalid_output", item, key, f"job {row['id']} output is not JSON"))
    completed_ids = {int(r["id"]) for rows in completed_steps.values() for r in rows}

    for row in step_results:
        key = row["unit_key"]
        counts["result_rows"] += int(row.get("result_rows") or 0)
        if int(row.get("result_writes") or 0) > 1:
            problems.append(_problem("duplicate_result_write", item, f"step:{key}", f"{row['result_writes']} writes"))
        if key not in completed_steps:
            problems.append(_problem("orphan_results", item, f"step:{key}", "results without a completed job"))
        if int(row.get("invalid_rows") or 0):
            problems.append(_problem("invalid_output", item, f"step:{key}", f"{row['invalid_rows']} non-object rows"))
    for row in vulnerabilities:
        counts["finding_rows"] += int(row.get("result_rows") or 0)
        metadata_id = int(row["metadata_id"])
        if int(row.get("result_writes") or 0) > 1:
            problems.append(
                _problem("duplicate_result_write", item, f"metadata:{metadata_id}", "findings written twice")
            )
        if metadata_id not in completed_ids:
            problems.append(
                _problem("orphan_results", item, f"metadata:{metadata_id}", "findings without a completed job")
            )
        if int(row.get("invalid_rows") or 0):
            problems.append(_problem("invalid_output", item, f"metadata:{metadata_id}", "non-object finding rows"))

    started_slots = scan.get("jobs_started")
    distinct_units = len(steps) + len(posts)
    warnings = []
    if started_slots is not None and int(started_slots) != distinct_units:
        warnings.append(f"{item}: jobs_started={started_slots} but {distinct_units} distinct units have jobs")
    return {"item": item, "status": item_status, "counts": dict(counts), "problems": problems, "warnings": warnings}


def check_assessment_jobs(assessment: dict, jobs: Iterable[dict]) -> dict:
    item = f"assessment:{assessment['item_id']}"
    status = assessment.get("status")
    active = status in ACTIVE_ASSESSMENT_STATUSES
    problems: list = []
    counts: dict = defaultdict(int)
    seen_keys: dict = defaultdict(int)
    for job in jobs:
        key = f"job:{job['unit_key']}"
        seen_keys[key] += 1
        counts["units_planned"] += 1
        counts[f"units_{job['status']}"] += 1
        if job["status"] == "running" and not active:
            problems.append(_problem("lost_running", item, key, f"job still running while assessment is {status}"))
        if job["status"] == "pending" and status == "completed":
            problems.append(_problem("lost_pending", item, key, "pending job in a completed assessment"))
        if job.get("invalid_output"):
            problems.append(_problem("invalid_output", item, key, f"job {job['id']} output is not JSON"))
        counts["attempts"] += int(job.get("attempts") or 0)
        counts["rate_limit_deferrals"] += int(job.get("rate_limit_deferrals") or 0)
    for key, n in seen_keys.items():
        if n > 1:
            problems.append(_problem("duplicate_unit", item, key, f"{n} rows"))
    return {"item": item, "status": status, "counts": dict(counts), "problems": problems, "warnings": []}


def reruns_after_success(attempt_events: Iterable[dict]) -> list:
    """Jobs that started a new attempt after an attempt already succeeded (unit run twice)."""

    succeeded: dict = {}
    problems = []
    for event in sorted(attempt_events, key=lambda e: int(e["id"])):
        key = (event["job_kind"], event.get("job_id"))
        if event.get("job_id") is None:
            continue
        if event["event"] == "attempt_finished" and event.get("outcome") == "succeeded":
            succeeded[key] = True
        elif event["event"] == "attempt_started" and succeeded.get(key):
            problems.append(_problem("rerun_after_success", f"{event['job_kind']}", f"job:{event['job_id']}"))
    return problems


def combine(results: list, extra_problems: Optional[list] = None) -> dict:
    problems = [p for r in results for p in r["problems"]] + list(extra_problems or [])
    by_type: dict = defaultdict(int)
    for problem in problems:
        by_type[problem["type"]] += 1
    totals: dict = defaultdict(int)
    for r in results:
        for key, value in r["counts"].items():
            totals[key] += value
    return {
        "ok": not problems,
        "problems_by_type": dict(by_type),
        "problems": problems[:MAX_LISTED_PROBLEMS],
        "problem_count": len(problems),
        "warnings": [w for r in results for w in r["warnings"]],
        "items": {r["item"]: {"status": r["status"], **r["counts"]} for r in results},
        "totals": dict(totals),
    }


def resume_check(before: dict, after_step_jobs: Iterable[dict], pause_at: str, resume_at: str) -> dict:
    """Compare a scan's units around a pause/resume.

    ``before`` maps unit_key -> status at the pause. A unit completed before the
    pause must not get a new job after the resume (run twice); a unit that was
    running at the pause must end completed/failed/interrupted after it (not lost).
    """

    grouped: dict = defaultdict(list)
    for row in after_step_jobs:
        grouped[row["unit_key"]].append(row)
    rerun = []
    lost = []
    for key, status in before.items():
        rows = grouped.get(key, [])
        if status == "completed":
            if any((parse_ts(r["started_at"]) or 0.0) > (parse_ts(resume_at) or 0.0) for r in rows):
                rerun.append(key)
        elif status == "running":
            final = _unit_state([r["status"] for r in rows])
            if final not in ("completed", "failed", "interrupted", "running"):
                lost.append(key)
    return {
        "ok": not rerun and not lost,
        "paused_at": pause_at,
        "resumed_at": resume_at,
        "units_completed_before": sum(1 for s in before.values() if s == "completed"),
        "units_running_at_pause": sum(1 for s in before.values() if s == "running"),
        "rerun_units": rerun[:50],
        "lost_units": lost[:50],
    }
