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


def ranking_schema() -> dict[str, Any]:
    return neutral_ranker_schema()


def build_ranking_prompt(
    *, target_context: str, ranker_text: str, anchors: list[dict[str, Any]], targets: list[dict[str, Any]]
) -> str:
    return build_neutral_ranker_prompt(
        target_context=target_context,
        ranker_text=ranker_text,
        anchors=[anchor_item(record) for record in anchors],
        targets=[ranking_item(record) for record in targets],
    )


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


def check_ranking_output(
    payload: Any,
    *,
    anchors: list[dict[str, Any]],
    targets: list[dict[str, Any]],
    ranker: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Validate a ranker response and return rank updates for every anchor and target.

    Each update is ``{"id", "rank"}`` plus, for targets, ``impact_level`` and
    the ``severity`` JSON stored on the finding.
    """

    target_items = [{"id": int(record["id"])} for record in targets]
    try:
        rankings = validate_neutral_ranker_payload(payload, targets=target_items)
    except OutputValidationError as exc:
        errors = getattr(exc, "errors", None)
        raise AssessmentOutputError(list(errors) if isinstance(errors, list) and errors else [str(exc)]) from exc
    total = len(anchors) + len(targets)
    out_of_range = [
        f"rankings[{index}].rank {item['rank']} for id {item['id']} is outside 1..{total}"
        for index, item in enumerate(rankings)
        if not 1 <= int(item["rank"]) <= total
    ]
    if out_of_range:
        raise AssessmentOutputError(out_of_range)
    merged = merge_ranked_order(rankings, [int(record["id"]) for record in anchors])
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
