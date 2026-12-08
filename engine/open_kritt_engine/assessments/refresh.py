"""Refresh of a completed security assessment (pure helpers).

A refresh is requested by the operator on a completed assessment whose member
scans gained findings (for example a scan continued after its job limit). The
backend appends a round to ``configuration.refreshes`` (``state: requested``)
and returns the assessment to ``pending`` at its ``collect`` stage. The
processor then walks the stages again; at each stage it plans only the work the
round needs, on job rows whose ``target_key`` starts with ``refresh-<round>:``,
and records what it planned or skipped on the stage plan row under
``refreshes``:

* collect: findings of the member scans that the assessment does not hold yet;
* dedupe: the new findings against the decided canonical findings (decided
  findings never change);
* validation and ranking: the new canonical findings only (existing verdicts and
  ranks are kept; new findings are merged into the existing order);
* applicability: reused;
* requirements: only the ASVS sections that the new canonical findings map to;
* surface and report: regenerated, the report lists every round.

When the report of the round is stored the round is marked ``completed``.
"""

from __future__ import annotations

from typing import Any

REFRESHES_KEY = "refreshes"
STATE_REQUESTED = "requested"
STATE_COMPLETED = "completed"


def refresh_rounds(configuration: Any) -> list[dict[str, Any]]:
    value = configuration.get(REFRESHES_KEY) if isinstance(configuration, dict) else None
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def active_refresh(assessment: dict[str, Any]) -> dict[str, Any] | None:
    """The requested refresh round of an assessment, if any (the last round that is not completed)."""

    rounds = refresh_rounds(assessment.get("configuration"))
    if not rounds or rounds[-1].get("state") != STATE_REQUESTED:
        return None
    try:
        number = int(rounds[-1].get("round"))
    except (TypeError, ValueError):
        return None
    return {**rounds[-1], "round": number}


def refresh_key(round_number: int, key: str) -> str:
    return f"refresh-{int(round_number)}:{key}"


def job_refresh_round(job: dict[str, Any]) -> int | None:
    target = job.get("target") if isinstance(job.get("target"), dict) else {}
    value = target.get("refresh")
    if value is None:
        key = str(job.get("target_key") or "")
        if not key.startswith("refresh-") or ":" not in key:
            return None
        value = key[len("refresh-") : key.index(":")]
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def plan_refresh_entry(plan_output: Any, round_number: int) -> dict[str, Any] | None:
    entries = plan_output.get(REFRESHES_KEY) if isinstance(plan_output, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and entry.get("round") == round_number:
            return entry
    return None


def with_refresh_entry(plan_output: Any, entry: dict[str, Any]) -> dict[str, Any]:
    """``plan_output`` with ``entry`` stored (replacing the entry of the same round)."""

    output = dict(plan_output) if isinstance(plan_output, dict) else {}
    entries = [
        item
        for item in output.get(REFRESHES_KEY) or []
        if isinstance(item, dict) and item.get("round") != entry.get("round")
    ]
    entries.append(entry)
    output[REFRESHES_KEY] = entries
    return output


def completed_rounds(configuration: Any, round_number: int, summary: dict[str, Any]) -> list[dict[str, Any]]:
    """``configuration.refreshes`` with round ``round_number`` marked completed and ``summary`` merged in."""

    out = []
    for item in refresh_rounds(configuration):
        if item.get("round") == round_number:
            item = {**item, **summary, "state": STATE_COMPLETED}
        out.append(item)
    return out


def refresh_history(configuration: Any, plan_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per refresh round: the request plus what each stage planned and skipped (for the report)."""

    history = []
    for item in refresh_rounds(configuration):
        number = item.get("round")
        stages = {}
        for row in plan_rows:
            output = row.get("output_json") if isinstance(row.get("output_json"), dict) else {}
            entry = plan_refresh_entry(output, number)
            if entry is not None:
                stages[row["stage"]] = {key: value for key, value in entry.items() if key != "round"}
        history.append({**item, "stages": stages})
    return history
