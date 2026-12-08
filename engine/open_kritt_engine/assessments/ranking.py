"""Severity ranking of canonical findings (stage ``ranking``).

Uses the neutral severity ranker contract (``neutral_ranker``): anchors are the
findings already ranked in this assessment, in rank order; targets are the next
unranked findings (at most ``RANKING_BATCH_SIZE``). Each target ``rank`` is its
1-based position in the merged anchor+target list. After every batch the
merged order is renumbered ``1..N`` for anchors and targets alike, so ranks in
an assessment are always unique and consecutive.

Findings whose validation verdict is ``false_positive`` are not ranked.

This module implements rankers with scoring ``definitions`` (the ranker text is
the level definitions). Rankers with scoring ``cvss4_evidence`` use
:mod:`.severity`, which computes technical severity from CVSS 4.0 base metrics
or an explicit rubric and reuses :func:`merge_ranked_order`.
"""

from __future__ import annotations

from typing import Any

from ..input_budget import FittedPrompt, fit_anchor_target_prompt
from ..neutral_ranker import build_neutral_ranker_prompt, neutral_ranker_schema, validate_neutral_ranker_payload
from ..schema import OutputValidationError
from .normalize import flow_text
from .schemas import AssessmentOutputError

# Neutral rankings carry about a dozen fields per finding; batches of 20 keep the
# final answer well below common per-response output limits. Earlier batches stay
# anchors, so the scale is shared across batches.
RANKING_BATCH_SIZE = 20
RANKER_MODE = "neutral"


def _validation(record: dict[str, Any]) -> dict[str, Any]:
    value = record.get("validation")
    return value if isinstance(value, dict) else {}


def ranking_candidates(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Canonical findings eligible for ranking, in a stable order."""

    eligible = [
        record
        for record in records
        if record.get("is_canonical") is not False and record.get("validation_verdict") != "false_positive"
    ]
    return sorted(eligible, key=lambda record: int(record["id"]))


def _effective(record: dict[str, Any], key: str) -> Any:
    validation = _validation(record)
    value = validation.get(key)
    if value not in (None, "", []):
        return value
    finding = record.get("finding") if isinstance(record.get("finding"), dict) else {}
    return record.get(key) if record.get(key) not in (None, "", []) else finding.get(key)


def ranking_item(record: dict[str, Any]) -> dict[str, Any]:
    """Finding as the neutral ranker sees it: validated mapping first, original analysis second."""

    finding = record.get("finding") if isinstance(record.get("finding"), dict) else {}
    validation = _validation(record)
    verdict = record.get("validation_verdict")
    if verdict:
        exploitable = (
            f"independent validation verdict: {verdict}; reachable: {validation.get('reachable') or 'unknown'}"
        )
        if validation.get("component_affected") in ("yes", "no", "unknown"):
            exploitable += f"; affected component version ships: {validation['component_affected']}"
    else:
        exploitable = "not independently validated"
    item: dict[str, Any] = {
        "id": int(record["id"]),
        "title": finding.get("title"),
        "summary": _effective(record, "summary"),
        "finding_class": _effective(record, "finding_class"),
        "vulnerability_type": finding.get("vulnerability_type"),
        "cwe": _effective(record, "cwe"),
        "file_path": finding.get("file_path"),
        "line": finding.get("line"),
        "exploitable": exploitable,
        "confidence": finding.get("confidence"),
        "verification_needed": finding.get("verification_needed"),
        "malicious_actor": finding.get("malicious_actor"),
        "preconditions": _effective(record, "preconditions"),
        "assumptions": _effective(record, "assumptions"),
        "attack_scenario": finding.get("attack_scenario"),
        "trigger_flow": flow_text(finding.get("trigger_flow")),
        "evidence_locations": finding.get("evidence_locations"),
        "malicious_input_example": finding.get("malicious_input_example"),
        "explanation": validation.get("verdict_reasoning") or finding.get("explanation"),
    }
    return item


def anchor_item(record: dict[str, Any]) -> dict[str, Any]:
    severity = record.get("severity") if isinstance(record.get("severity"), dict) else {}
    return {
        **ranking_item(record),
        "impact_level": record.get("impact_level"),
        "root_bug": severity.get("root_bug"),
    }


def next_ranking_batch(
    records: list[dict[str, Any]], *, batch_size: int = RANKING_BATCH_SIZE
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return ``(anchors, targets)``: ranked candidates in rank order and the next unranked ones."""

    candidates = ranking_candidates(records)
    anchors = sorted(
        (record for record in candidates if record.get("rank") is not None),
        key=lambda record: (int(record["rank"]), int(record["id"])),
    )
    targets = [record for record in candidates if record.get("rank") is None][: max(1, batch_size)]
    return anchors, targets


def ranking_batches_needed(records: list[dict[str, Any]], *, batch_size: int = RANKING_BATCH_SIZE) -> int:
    unranked = sum(1 for record in ranking_candidates(records) if record.get("rank") is None)
    return (unranked + batch_size - 1) // batch_size


# -- parallel batches ---------------------------------------------------------------
#
# Ranking jobs of one assessment run in parallel. Each job reserves a disjoint set of
# unranked findings on its job row (``target.finding_ids``) when it is claimed, under the
# assessment row lock, ranks them against the findings ranked at that moment (its anchor
# snapshot) and merges its result into the then-current order, again under the lock.

# A finding whose ranking job failed is ranked again in a smaller batch, so one finding
# that cannot be ranked does not take nineteen others with it. After this many failed
# jobs it is left unranked, and the stage plan says so.
RANKING_MAX_TARGET_FAILURES = 3
LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def retry_batch_size(failures: int, *, batch_size: int = RANKING_BATCH_SIZE) -> int:
    """Targets per batch for findings whose ranking job already failed ``failures`` times."""

    return batch_size if failures <= 0 else max(1, batch_size // 4**failures)


def job_target_ids(job: dict[str, Any]) -> list[int]:
    """The finding ids a ranking job reserved (empty for a job that has not been claimed)."""

    target = job.get("target") if isinstance(job.get("target"), dict) else {}
    ids = target.get("finding_ids")
    return [int(value) for value in ids] if isinstance(ids, list) else []


def ranking_pool(
    records: list[dict[str, Any]],
    jobs: list[dict[str, Any]],
    *,
    exclude_job_id: int | None = None,
    blocked_marker: str | None = None,
) -> tuple[list[dict[str, Any]], dict[int, int], dict[int, str]]:
    """Return ``(free, failures, excluded)`` for the ranking jobs of one assessment.

    ``free`` are the unranked candidates no pending or running job has reserved, by id;
    ``failures`` counts the failed jobs each finding was a target of; ``excluded`` maps
    the unranked findings that are no longer offered to the reason. A finding returns
    to the pool when its job fails. It does not when the provider blocked that job
    under its cyber-safety policy (``blocked_marker`` in the job error), so a blocked
    request is never sent again, or once it failed ``RANKING_MAX_TARGET_FAILURES`` times.
    """

    reserved: set[int] = set()
    failures: dict[int, int] = {}
    blocked: set[int] = set()
    for job in jobs:
        if job.get("kind") != "model" or (exclude_job_id is not None and int(job["id"]) == exclude_job_id):
            continue
        ids = job_target_ids(job)
        if job.get("status") in ("pending", "running"):
            reserved.update(ids)
        elif job.get("status") == "failed":
            for finding_id in ids:
                failures[finding_id] = failures.get(finding_id, 0) + 1
            if blocked_marker and blocked_marker in str(job.get("error") or ""):
                blocked.update(ids)
    free: list[dict[str, Any]] = []
    excluded: dict[int, str] = {}
    for record in ranking_candidates(records):
        finding_id = int(record["id"])
        if record.get("rank") is not None or finding_id in reserved:
            continue
        if finding_id in blocked:
            excluded[finding_id] = "its ranking job was blocked by the provider's cyber-safety policy"
        elif failures.get(finding_id, 0) >= RANKING_MAX_TARGET_FAILURES:
            excluded[finding_id] = f"its ranking job failed {failures[finding_id]} times"
        else:
            free.append(record)
    return free, failures, excluded


def next_free_batch(free: list[dict[str, Any]], failures: dict[int, int]) -> list[dict[str, Any]]:
    """The next targets from ``free``: findings with the same failure count as the first one."""

    if not free:
        return []
    count = failures.get(int(free[0]["id"]), 0)
    same = [record for record in free if failures.get(int(record["id"]), 0) == count]
    return same[: retry_batch_size(count)]


def free_batches_needed(free: list[dict[str, Any]], failures: dict[int, int]) -> int:
    """Jobs needed to rank ``free`` with :func:`next_free_batch`."""

    by_count: dict[int, int] = {}
    for record in free:
        count = failures.get(int(record["id"]), 0)
        by_count[count] = by_count.get(count, 0) + 1
    return sum((total + retry_batch_size(count) - 1) // retry_batch_size(count) for count, total in by_count.items())


def merge_batch_into_current(
    records: list[dict[str, Any]],
    updates: list[dict[str, Any]],
    *,
    snapshot_anchor_ids: list[int],
    sort_by_level: bool,
) -> list[dict[str, Any]]:
    """Merge one batch, ranked against a snapshot of the anchors, into the current order.

    ``records`` are the assessment findings as they are now; ``updates`` is the batch
    result in its merged order (anchors of the snapshot carry only ``id`` and ``rank``,
    targets also ``impact_level`` and ``severity``). Other batches may have been merged
    since the snapshot was taken:

    * every finding already ranked keeps its place relative to the others;
    * a target is placed after the snapshot anchor it followed, behind the findings
      other batches placed after that anchor meanwhile, in the order of its batch;
    * with ``sort_by_level`` the result is then ordered by level (stable), so a lower
      level never outranks a higher one;
    * a target that is ranked already is left alone, so no finding is ranked twice.

    Returns the updates to store: ``{"id", "rank"}`` for each finding whose rank
    changes, plus the target fields for each target. Ranks are ``1..N`` without gaps.
    """

    ranked = sorted(
        (record for record in ranking_candidates(records) if record.get("rank") is not None),
        key=lambda record: (int(record["rank"]), int(record["id"])),
    )
    current_rank = {int(record["id"]): int(record["rank"]) for record in ranked}
    levels = {int(record["id"]): str(record.get("impact_level") or "") for record in ranked}
    snapshot = set(int(value) for value in snapshot_anchor_ids)

    after: dict[int | None, list[dict[str, Any]]] = {}
    previous: int | None = None
    for update in sorted(updates, key=lambda item: (int(item["rank"]), int(item["id"]))):
        finding_id = int(update["id"])
        if "impact_level" not in update:
            if finding_id in snapshot and finding_id in current_rank:
                previous = finding_id
            continue
        if finding_id not in current_rank:
            after.setdefault(previous, []).append(update)
            levels[finding_id] = str(update["impact_level"])
    targets = {int(update["id"]): update for group in after.values() for update in group}

    order: list[int] = []
    segment: int | None = None
    for record in ranked:
        finding_id = int(record["id"])
        if finding_id in snapshot:
            order.extend(int(update["id"]) for update in after.pop(segment, []))
            segment = finding_id
        order.append(finding_id)
    order.extend(int(update["id"]) for update in after.pop(segment, []))
    # Not reached: every predecessor is a ranked snapshot anchor. Nothing may be lost if it is.
    order.extend(int(update["id"]) for group in after.values() for update in group)
    if sort_by_level:
        order.sort(key=lambda finding_id: LEVEL_ORDER.get(levels.get(finding_id, ""), LEVEL_ORDER["informational"]))

    stored: list[dict[str, Any]] = []
    for position, finding_id in enumerate(order, start=1):
        update = targets.get(finding_id)
        if update is None:
            if current_rank[finding_id] != position:
                stored.append({"id": finding_id, "rank": position})
            continue
        severity = update.get("severity")
        stored.append(
            {
                **update,
                "rank": position,
                "severity": {**severity, "rank": position} if isinstance(severity, dict) else severity,
            }
        )
    return stored


def ranking_schema() -> dict[str, Any]:
    return neutral_ranker_schema()


def build_ranking_prompt(
    *,
    target_context: str,
    ranker_text: str,
    anchors: list[dict[str, Any]],
    targets: list[dict[str, Any]],
    anchors_total: int | None = None,
    anchor_field_chars: int | None = None,
    target_field_chars: int | None = None,
) -> str:
    """The neutral ranker prompt; the last three arguments are only set by the input budget."""

    return build_neutral_ranker_prompt(
        target_context=target_context,
        ranker_text=ranker_text,
        anchors=[anchor_item(record) for record in anchors],
        targets=[ranking_item(record) for record in targets],
        anchors_total=anchors_total,
        anchor_field_chars=anchor_field_chars,
        target_field_chars=target_field_chars,
    )


def fit_ranking_prompt(
    *,
    target_context: str,
    ranker_text: str,
    anchors: list[dict[str, Any]],
    targets: list[dict[str, Any]],
    budget: int,
    allow_split: bool = True,
) -> FittedPrompt:
    """The ranking prompt for a batch, reduced only as far as the input budget requires.

    Every ranked finding is an anchor of the next batch, so the prompt grows with the
    assessment. ``FittedPrompt.anchors`` are the anchors shown and ``FittedPrompt.targets``
    the targets of this batch (the others stay unranked for a later batch).
    """

    def render(shown, batch, anchor_field_chars, target_field_chars):
        return build_ranking_prompt(
            target_context=target_context,
            ranker_text=ranker_text,
            anchors=shown,
            targets=batch,
            anchors_total=len(anchors),
            anchor_field_chars=anchor_field_chars,
            target_field_chars=target_field_chars,
        )

    return fit_anchor_target_prompt(render, anchors=anchors, targets=targets, budget=budget, allow_split=allow_split)


def merge_ranked_order(
    rankings: list[dict[str, Any]], anchor_ids: list[int]
) -> list[tuple[int, dict[str, Any] | None]]:
    """Place targets at their requested positions; anchors fill the gaps in their existing order."""

    pending = sorted(rankings, key=lambda item: (int(item["rank"]), int(item["id"])))
    merged: list[tuple[int, dict[str, Any] | None]] = []
    target_index = 0
    anchor_index = 0
    for position in range(1, len(pending) + len(anchor_ids) + 1):
        next_target = pending[target_index] if target_index < len(pending) else None
        if next_target is not None and (int(next_target["rank"]) <= position or anchor_index >= len(anchor_ids)):
            merged.append((int(next_target["id"]), next_target))
            target_index += 1
        else:
            merged.append((anchor_ids[anchor_index], None))
            anchor_index += 1
    return merged


def merge_ranked_order_with_hidden_anchors(
    rankings: list[dict[str, Any]], *, shown_anchor_ids: list[int], anchor_ids: list[int]
) -> list[tuple[int, dict[str, Any] | None]]:
    """Merge targets ranked against a sample of the anchors into all anchors.

    ``shown_anchor_ids`` is the sample the model saw, a subsequence of ``anchor_ids``.
    Every anchor keeps its place; a target that follows a shown anchor is placed directly
    after it, ahead of the anchors that were not shown.
    """

    merged: list[tuple[int, dict[str, Any] | None]] = []
    index = 0
    for finding_id, item in merge_ranked_order(rankings, shown_anchor_ids):
        if item is not None:
            merged.append((finding_id, item))
            continue
        while index < len(anchor_ids) and anchor_ids[index] != finding_id:
            merged.append((anchor_ids[index], None))
            index += 1
        if index < len(anchor_ids):
            merged.append((finding_id, None))
            index += 1
    merged.extend((finding_id, None) for finding_id in anchor_ids[index:])
    return merged


def check_ranking_output(
    payload: Any,
    *,
    anchors: list[dict[str, Any]],
    targets: list[dict[str, Any]],
    ranker: dict[str, Any] | None = None,
    shown_anchors: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Validate a ranker response and return rank updates for every anchor and target.

    Each update is ``{"id", "rank"}`` plus, for targets, ``impact_level`` and
    the ``severity`` JSON stored on the finding. ``shown_anchors`` is set when the
    input budget showed the model only a sample of ``anchors``: target ranks then
    refer to the shown anchors, and the updates still cover every anchor.
    """

    shown = anchors if shown_anchors is None else shown_anchors

    target_items = [{"id": int(record["id"])} for record in targets]
    try:
        rankings = validate_neutral_ranker_payload(payload, targets=target_items)
    except OutputValidationError as exc:
        errors = getattr(exc, "errors", None)
        raise AssessmentOutputError(list(errors) if isinstance(errors, list) and errors else [str(exc)]) from exc
    total = len(shown) + len(targets)
    out_of_range = [
        f"rankings[{index}].rank {item['rank']} for id {item['id']} is outside 1..{total}"
        for index, item in enumerate(rankings)
        if not 1 <= int(item["rank"]) <= total
    ]
    if out_of_range:
        raise AssessmentOutputError(out_of_range)
    merged = merge_ranked_order_with_hidden_anchors(
        rankings,
        shown_anchor_ids=[int(record["id"]) for record in shown],
        anchor_ids=[int(record["id"]) for record in anchors],
    )
    ranker_info = {
        "ranker_mode": RANKER_MODE,
        "ranker_id": (ranker or {}).get("id"),
        "ranker_name": (ranker or {}).get("name"),
    }
    updates: list[dict[str, Any]] = []
    for position, (finding_id, item) in enumerate(merged, start=1):
        if item is None:
            updates.append({"id": finding_id, "rank": position})
            continue
        updates.append(
            {
                "id": finding_id,
                "rank": position,
                "impact_level": str(item["impact_level"]),
                "severity": {**ranker_info, **item, "rank": position, "requested_rank": int(item["rank"])},
            }
        )
    return updates
