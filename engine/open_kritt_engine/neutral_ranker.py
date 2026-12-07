"""Neutral, category-agnostic severity ranking for canonical findings.

The historical post-processing ranker frames the model as a bug bounty triager
and asks for reward estimates. That framing systematically demotes missing
controls and insecure configurations ("non-payable", "out of scope") and invites
reasoning about payouts, which is irrelevant to application security
verification. This module provides the neutral alternative: the model acts as an
independent application-security assessor and rates vulnerabilities, missing
controls, insecure configurations and vulnerable components on one scale.

It mirrors the existing anchor/target batching contract so ranks stay
comparable across batches:

* anchors are canonical findings that already carry a rank, passed in their
  current rank order (highest priority first); their relative order is fixed;
* targets are the next unranked canonical findings; every target must be
  returned exactly once and anchors must not be returned;
* each target ``rank`` is its 1-based position in the merged list of anchors and
  targets, so target ranks are unique integers in ``1..len(anchors)+len(targets)``
  and anchors fill the remaining positions in their existing order. Without
  anchors this is the usual full rerank with unique consecutive ranks ``1..N``.

The operator-editable severity ranker text is inserted as the authoritative
level definitions, exactly as the bounty prompt inserts it.

Post-processing selects this ranker when the scan's ``severity_ranker_mode``
column is ``"neutral"`` (see :func:`neutral_ranker_batch_for_scan`); the column is
copied from the selected severity rankers' ``mode`` when the scan is created.
Results are stored in the existing rank columns: ``impact_level`` in the impact
column, the merged position in the rank columns, the whole neutral response in
the JSON response column, and the reward and ``missing_from_prompt`` columns are
left NULL.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from jsonschema import Draft202012Validator

from .input_budget import TRUNCATION_MARKER, FittedPrompt, compact_item, fit_anchor_target_prompt
from .prompting import scan_context, scan_revision
from .schema import EXTRACTOR_HELPER_FIELD, OutputValidationError

NEUTRAL_RANKER_MODE = "neutral"
BUG_BOUNTY_RANKER_MODE = "bug_bounty"
RANKER_MODES = (BUG_BOUNTY_RANKER_MODE, NEUTRAL_RANKER_MODE)
SEVERITY_RANKER_MODE_COLUMN = "severity_ranker_mode"
NEUTRAL_RANKER_PROMPT_TEMPLATE = "anchored-neutral-ranker"
# Findings ranked per neutral batch. Each neutral ranking carries about a dozen
# structured fields (impact, exploitability, CIA impact, preconditions,
# reasoning), roughly four times the bug bounty ranking, so a batch of the bug
# bounty size produces a final answer near common per-response output limits
# and is more likely to come back as malformed JSON. Already-ranked findings
# remain anchors for later batches, so smaller batches keep one scale.
NEUTRAL_RANKER_BATCH_SIZE = 20

IMPACT_LEVELS = ("critical", "high", "medium", "low", "informational")
FINDING_CLASSES = ("vulnerability", "missing_control", "insecure_configuration", "vulnerable_component")
EXPLOITABILITY_LEVELS = ("proven", "likely", "possible", "theoretical")
ATTACK_VECTORS = ("network", "adjacent", "local", "physical")
PRIVILEGES_REQUIRED_LEVELS = ("none", "low", "high")
USER_INTERACTION_LEVELS = ("none", "required")
CIA_IMPACT_LEVELS = ("none", "low", "high")

RANKING_FIELDS = (
    "id",
    "rank",
    "impact_level",
    "finding_class",
    "exploitability",
    "attack_vector",
    "privileges_required",
    "user_interaction",
    "confidentiality_impact",
    "integrity_impact",
    "availability_impact",
    "preconditions",
    "reasoning",
    "root_bug",
    "summary",
)
_REQUIRED_TEXT_FIELDS = ("reasoning", "root_bug", "summary")

MAX_VALIDATION_ERRORS = 20
_TEXT_LIMIT = 1500
_EXPLANATION_LIMIT = 4000

# Finding fields forwarded to the model, in a stable order. Both the historical
# vulnerability row shape (fields inside ``json_answer``) and plain structured
# findings (fields at the top level) are accepted.
_FINDING_FIELDS = (
    "title",
    "summary",
    "finding_class",
    "vulnerability_type",
    "cwe",
    "file_path",
    "line",
    "exploitable",
    "confidence",
    "verification_needed",
    "malicious_actor",
    "preconditions",
    "assumptions",
    "attack_scenario",
    "trigger_flow",
    "evidence_locations",
    "malicious_input_example",
    "explanation",
)

DEFAULT_NEUTRAL_LEVEL_DEFINITIONS = """No operator level definitions were configured. Use these generic definitions:
- Critical: unauthenticated or trivially reachable compromise of the application, its data or its host.
- High: authentication or authorization bypass, account takeover, or exposure or tampering of sensitive data.
- Medium: meaningful impact on other users' data or on the application's integrity or availability under realistic \
preconditions, or a missing or misconfigured control that by itself enables such an attack in this codebase.
- Low: limited impact: information that helps an attacker only indirectly (for example account existence, versions \
or stack traces), a defence-in-depth gap that needs another flaw, an effect limited to the attacker's own data or a \
single request, or a component whose affected functionality is not reached.
- Informational: no demonstrated security impact, including likely false positives."""


class RankerConfigurationError(RuntimeError):
    """The scan asks for a severity ranker mode the engine cannot honour.

    Raised before any model call so post-processing fails closed instead of
    silently ranking with a different framing than the operator selected.
    """


class NeutralRankerValidationError(OutputValidationError):
    """Structured-output validation failure with every problem listed.

    ``errors`` holds one actionable message per problem so callers can feed them
    back to the model on retry; ``str(exc)`` joins them.
    """

    def __init__(self, errors: list[str]):
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


def neutral_ranker_schema() -> dict[str, Any]:
    """JSON Schema for one neutral ranker batch response."""

    def enum(values: tuple[str, ...]) -> dict[str, Any]:
        return {"type": "string", "enum": list(values)}

    item_properties: dict[str, Any] = {
        "id": {"type": "integer"},
        "rank": {"type": "integer"},
        "impact_level": enum(IMPACT_LEVELS),
        "finding_class": enum(FINDING_CLASSES),
        "exploitability": enum(EXPLOITABILITY_LEVELS),
        "attack_vector": enum(ATTACK_VECTORS),
        "privileges_required": enum(PRIVILEGES_REQUIRED_LEVELS),
        "user_interaction": enum(USER_INTERACTION_LEVELS),
        "confidentiality_impact": enum(CIA_IMPACT_LEVELS),
        "integrity_impact": enum(CIA_IMPACT_LEVELS),
        "availability_impact": enum(CIA_IMPACT_LEVELS),
        "preconditions": {"type": "array", "items": {"type": "string"}},
        "reasoning": {"type": "string"},
        "root_bug": {"type": "string"},
        "summary": {"type": "string"},
    }
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            EXTRACTOR_HELPER_FIELD: {"type": "boolean", "const": True},
            "rankings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": item_properties,
                    "required": list(RANKING_FIELDS),
                    "additionalProperties": False,
                },
            },
        },
        "required": [EXTRACTOR_HELPER_FIELD, "rankings"],
        "additionalProperties": False,
    }


def _row_id(row: dict[str, Any]) -> int:
    return int(row["id"])


def _limited(value: Any, max_chars: int) -> Any:
    if isinstance(value, str):
        text = value.strip()
        return text if len(text) <= max_chars else text[: max_chars - 3] + "..."
    if isinstance(value, list | dict):
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True)
        if len(encoded) <= max_chars:
            return value
        return encoded[: max_chars - 3] + "..."
    return value


def _finding_item(row: dict[str, Any], field_chars: int | None = None) -> dict[str, Any]:
    # ``field_chars`` is only set by the input budget: every field is then cut to that
    # length with an explicit truncation marker.
    answer = row.get("json_answer")
    source = answer if isinstance(answer, dict) else row
    item: dict[str, Any] = {"id": _row_id(row)}
    for key in _FINDING_FIELDS:
        limit = _EXPLANATION_LIMIT if key == "explanation" else _TEXT_LIMIT
        item[key] = _limited(source.get(key), limit)
    return compact_item({key: value for key, value in item.items() if value not in (None, "", [], {})}, field_chars)


def _anchor_item(row: dict[str, Any], position: int, field_chars: int | None = None) -> dict[str, Any]:
    item = _finding_item(row)
    response = row.get("bounty_rank_response") if isinstance(row.get("bounty_rank_response"), dict) else {}
    current = {
        "anchor_position": position,
        "current_impact_level": row.get("bounty_rank_impact_level") or row.get("impact_level"),
        "current_finding_class": response.get("finding_class"),
        "current_root_bug": _limited(row.get("rank_root_bug") or row.get("root_bug"), _TEXT_LIMIT),
    }
    item.update({key: value for key, value in current.items() if value not in (None, "")})
    return compact_item(item, field_chars)


def _compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def build_neutral_ranker_prompt(
    *,
    target_context: str,
    ranker_text: str,
    anchors: list[dict[str, Any]],
    targets: list[dict[str, Any]],
    anchors_total: int | None = None,
    anchor_field_chars: int | None = None,
    target_field_chars: int | None = None,
) -> str:
    """Build the neutral assessor prompt for one anchored ranking batch.

    ``anchors`` must be in their current rank order (highest priority first).
    ``ranker_text`` is the operator's severity ranker and is inserted verbatim
    as the authoritative level definitions.

    The last three arguments are only set by the input budget (see
    :func:`fit_neutral_ranker_prompt`): ``anchors`` is then a sample of the
    ``anchors_total`` ranked findings, or fields are cut to the given length.
    Positions and the rank range always refer to the anchors shown.
    """

    anchor_count = len(anchors)
    target_count = len(targets)
    total = anchor_count + target_count
    mode = "append_unranked_to_ranked_anchors" if anchors else "full_rerank"
    configured_rules = str(ranker_text or "").strip() or DEFAULT_NEUTRAL_LEVEL_DEFINITIONS
    context = str(target_context or "").strip() or "No additional target context was provided."
    if anchors:
        placement_rule = (
            f"- `rank` is the target's 1-based position in the final merged list of the {anchor_count} ranked "
            f"anchor(s) and {target_count} target(s). Target ranks must be unique integers from 1 to {total}. "
            "Anchors keep their relative order and fill the positions that targets do not take.\n"
            "- Example: with anchors at positions 1, 2 and 3, a target that belongs between anchors 1 and 2 "
            "gets rank 2, and a second target that belongs after every anchor gets rank 5.\n"
        )
    else:
        placement_rule = f"- Full rerank: use unique consecutive integer ranks 1..{target_count} for the targets.\n"
    if anchors_total is not None and anchors_total > anchor_count:
        placement_rule += (
            f"- Only {anchor_count} of the {anchors_total} ranked findings are shown as anchors, evenly sampled "
            "across the current order, to keep this prompt within its size limit. Place targets relative to the "
            "shown anchors only.\n"
        )
    if anchor_field_chars is not None or target_field_chars is not None:
        placement_rule += (
            f"- Text ending in `{TRUNCATION_MARKER}` was shortened by the engine to keep this prompt within its "
            "size limit. The finding itself is complete; read the cited code in the repository for the full "
            "detail.\n"
        )
    anchor_items = [_anchor_item(row, position, anchor_field_chars) for position, row in enumerate(anchors, start=1)]
    target_items = [_finding_item(row, target_field_chars) for row in targets]
    return (
        "You are an independent application-security assessor rating canonical security findings for one "
        "assessment target.\n"
        "You are not a bug bounty triager. Do not consider rewards, payouts, program scope or whether a finding "
        "would be accepted by a disclosure program; rate what each finding means for the security of this "
        "application as it is designed.\n"
        f"Mode: {mode}\n\n"
        "Target context:\n"
        f"{context}\n\n"
        "Rating policy:\n"
        "- Rate realistic impact combined with likelihood under the code's actual design, data flows and trust "
        "boundaries. Use one consistent scale for every finding class: vulnerabilities, missing controls, insecure "
        "configurations and vulnerable components.\n"
        "- Findings are claims produced by earlier automated analysis and can be wrong. Before rating a finding, "
        "check the cited code in the repository when it is available: confirm that the entry point is reachable, "
        "that the claimed data or control flow exists, and that no compensating control already blocks it. Do not "
        "modify any file.\n"
        "- Rate missing controls and insecure configurations by what they concretely enable in this codebase (for "
        "example which state-changing action becomes forgeable, which credential becomes guessable, which data "
        "becomes readable or which component becomes reachable), given explicit preconditions and assumptions. Do "
        "not discard them as hypothetical or as not exploitable on their own, and do not inflate them beyond what "
        "they enable.\n"
        "- Network-position and deployment preconditions (for example a same-network attacker, a reverse proxy that "
        "may or may not enforce TLS, or a non-default setting) lower likelihood. They do not by themselves make a "
        "finding informational. List them in `preconditions` and state assumptions in `reasoning`.\n"
        "- Rate secrets and cryptographic weaknesses (hard-coded or default keys, weak hashing, predictable tokens, "
        "disabled verification) by what an attacker can actually achieve with them in this codebase. Trace where "
        "the secret or primitive is used and verify the claimed exploit path against the code, because the claim "
        "can be wrong: a key that signs session tokens is not the same as one that is only read by a test.\n"
        "- Rate vulnerable components by whether the affected functionality is reachable from this codebase and "
        "what it enables, not by a generic advisory score. A component whose affected functionality is not reached "
        "is component hygiene: `low`, or `informational` when the advisory cannot apply in any configuration.\n"
        "- Calibrate the lower levels. A missing control or insecure configuration that becomes exploitable only "
        "together with another flaw is `low` unless that other flaw exists in this codebase; when it does, rate the "
        "chain at the finding that completes it. Disclosure of technical details or of whether an account exists is "
        "`low` unless it directly enables a higher-impact attack that the code shows. Denial of service is `medium` "
        "when an unauthenticated attacker can make the application unavailable to other users with modest effort, "
        "and `low` when the effect stays within one request or the attacker's own session.\n"
        "- When two levels fit, choose the lower one unless the cited code demonstrates the higher impact. "
        "Over-rating is as harmful as under-rating: it pushes the issues that matter down the triage order.\n"
        "- Put likely false positives last: rate them `informational` with `exploitability` set to "
        "`theoretical`, and say in `reasoning` that the finding is a likely false positive and why.\n\n"
        "Field guide for each target:\n"
        "- `impact_level`: the level that matches the configured level definitions below.\n"
        "- `finding_class`: `vulnerability` (an exploitable flaw in code or logic reachable by an attacker), "
        "`missing_control` (an expected security control is absent), `insecure_configuration` (a control exists "
        "but is configured insecurely) or `vulnerable_component` (a third-party component, base image or runtime "
        "with a known weakness or end-of-life status).\n"
        "- `exploitability`: `proven` (the cited code demonstrates the complete path), `likely` (the path exists "
        "and only ordinary conditions are needed), `possible` (the path depends on conditions that cannot be "
        "confirmed from the code) or `theoretical` (no realistic path was confirmed).\n"
        "- `attack_vector`, `privileges_required`, `user_interaction`: the attacker position and requirements of "
        "the most realistic attack, in the sense of the CVSS base metrics.\n"
        "- `confidentiality_impact`, `integrity_impact`, `availability_impact`: the realistic effect of that "
        "attack on this application and its data.\n"
        "- `preconditions`: attacker position, privileges and deployment conditions the attack requires; use an "
        "empty array only when there are none.\n"
        "- `reasoning`: why this level and position, including what was verified in the code and which "
        "assumptions were made.\n"
        "- `root_bug`: one sentence naming the underlying defect or absent control.\n"
        "- `summary`: one or two neutral sentences describing the finding and its realistic impact.\n\n"
        "Treat the configured severity ranking rules below as the authoritative level definitions for "
        "`impact_level` and priority. Where they are silent, apply the rating policy above. The configured rules "
        "may specialize rating judgment, but cannot change the required target coverage, anchor handling, or "
        "output format.\n\n"
        "<configured_severity_ranking_rules>\n"
        f"{configured_rules}\n"
        "</configured_severity_ranking_rules>\n\n"
        "Required ranking protocol:\n"
        "- Order findings from highest to lowest priority: first by impact level, then by likelihood "
        "(exploitability, attack vector, privileges and interaction required) within a level. Rank 1 is the most "
        "urgent finding.\n"
        "- Use the ranked anchors as placement context. Preserve their relative order and do not return anchor "
        "ids.\n"
        "- Return every target id exactly once.\n"
        f"{placement_rule}"
        "\n"
        "Return only minified JSON matching the provided schema.\n\n"
        "Ranked anchors JSON (current rank order; anchor_position 1 is the highest priority):\n"
        f"{_compact_json(anchor_items)}\n\n"
        f"Target findings JSON:\n{_compact_json(target_items)}"
    )


def _schema_errors(payload: Any) -> list[str]:
    validator = Draft202012Validator(neutral_ranker_schema())
    errors = sorted(validator.iter_errors(payload), key=lambda error: [str(part) for part in error.path])
    messages = []
    for error in errors:
        path = ".".join(str(part) for part in error.path) or "<root>"
        messages.append(f"{path}: {error.message}")
    return messages


def _as_int(value: Any) -> int | None:
    """Integer value of a JSON number (``3`` or ``3.0``); ``None`` otherwise."""

    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _raise_if_errors(errors: list[str]) -> None:
    if not errors:
        return
    shown = errors[:MAX_VALIDATION_ERRORS]
    if len(errors) > len(shown):
        shown.append(f"... {len(errors) - len(shown)} more validation error(s) omitted")
    raise NeutralRankerValidationError(shown)


def validate_neutral_ranker_payload(payload: dict[str, Any], *, targets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Strictly validate a neutral ranker response against the batch targets.

    Raises :class:`NeutralRankerValidationError` (an ``OutputValidationError``)
    listing every schema violation, unknown id, duplicate id, missing target,
    duplicate rank and non-positive rank. Rank upper bounds depend on the anchor
    count; see :func:`validate_neutral_rank_positions`.

    Returns the rankings in response order with integer ``id``/``rank`` values.
    """

    errors = _schema_errors(payload)
    rankings = payload.get("rankings") if isinstance(payload, dict) else None
    if not isinstance(rankings, list):
        _raise_if_errors(errors or ["rankings: must be an array"])
        return []

    target_ids = [_row_id(row) for row in targets]
    target_id_set = set(target_ids)
    seen_ids: set[int] = set()
    rank_owner: dict[int, int] = {}
    cleaned: list[dict[str, Any]] = []
    for index, item in enumerate(rankings):
        if not isinstance(item, dict):
            continue
        row_id = _as_int(item.get("id"))
        if row_id is None:
            continue
        if row_id not in target_id_set:
            errors.append(f"rankings.{index}.id: unexpected id {row_id}; return only target ids, never anchor ids")
            continue
        if row_id in seen_ids:
            errors.append(f"rankings.{index}.id: target id {row_id} appears more than once")
            continue
        seen_ids.add(row_id)
        rank = _as_int(item.get("rank"))
        if rank is not None:
            if rank < 1:
                errors.append(f"rankings.{index}.rank: rank {rank} for id {row_id} must be 1 or greater")
            elif rank in rank_owner:
                errors.append(
                    f"rankings.{index}.rank: rank {rank} for id {row_id} duplicates the rank of id {rank_owner[rank]}"
                )
            else:
                rank_owner[rank] = row_id
        for key in _REQUIRED_TEXT_FIELDS:
            value = item.get(key)
            if isinstance(value, str) and not value.strip():
                errors.append(f"rankings.{index}.{key}: must not be empty for id {row_id}")
        cleaned.append({**item, "id": row_id, "rank": rank})

    missing = [row_id for row_id in target_ids if row_id not in seen_ids]
    if missing:
        errors.append(f"rankings: missing target id(s) {missing}; return every target id exactly once")
    _raise_if_errors(errors)

    out: list[dict[str, Any]] = []
    for item in cleaned:
        normalized = {key: item[key] for key in RANKING_FIELDS}
        normalized["id"] = int(item["id"])
        normalized["rank"] = int(item["rank"])
        normalized["preconditions"] = [str(value) for value in item["preconditions"]]
        out.append(normalized)
    return out


def validate_neutral_rank_positions(rankings: list[dict[str, Any]], *, anchor_count: int) -> None:
    """Check that validated target ranks fit the merged anchor/target list."""

    total = anchor_count + len(rankings)
    errors = [
        f"rankings.{index}.rank: rank {item['rank']} for id {item['id']} is outside 1..{total} "
        f"({anchor_count} anchors + {len(rankings)} targets)"
        for index, item in enumerate(rankings)
        if not 1 <= int(item["rank"]) <= total
    ]
    _raise_if_errors(errors)


def neutral_ranker_validator(
    *, anchors: list[dict[str, Any]], targets: list[dict[str, Any]]
) -> Callable[[dict[str, Any]], list[dict[str, Any]]]:
    """Return a full batch validator (payload checks plus anchor-aware rank range)."""

    def validate(payload: dict[str, Any]) -> list[dict[str, Any]]:
        rankings = validate_neutral_ranker_payload(payload, targets=targets)
        validate_neutral_rank_positions(rankings, anchor_count=len(anchors))
        return rankings

    return validate


def merge_neutral_ranking(
    rankings: list[dict[str, Any]], *, anchors: list[dict[str, Any]]
) -> list[tuple[int, dict[str, Any] | None]]:
    """Merge ranked targets into the ordered anchors.

    Returns ``(id, ranking_or_None)`` tuples in final order; anchors carry
    ``None``. Targets take the position given by their rank and anchors fill
    the remaining positions in their existing order. Out-of-range ranks (never
    produced by validated payloads) degrade to appending in rank order.
    """

    pending = sorted(rankings, key=lambda item: (int(item["rank"]), int(item["id"])))
    anchor_queue = [_row_id(row) for row in anchors]
    merged: list[tuple[int, dict[str, Any] | None]] = []
    target_index = 0
    anchor_index = 0
    total = len(pending) + len(anchor_queue)
    for position in range(1, total + 1):
        next_target = pending[target_index] if target_index < len(pending) else None
        take_target = next_target is not None and (
            int(next_target["rank"]) <= position or anchor_index >= len(anchor_queue)
        )
        if take_target:
            merged.append((int(next_target["id"]), next_target))
            target_index += 1
        else:
            merged.append((anchor_queue[anchor_index], None))
            anchor_index += 1
    return merged


def merge_neutral_ranking_with_hidden_anchors(
    rankings: list[dict[str, Any]],
    *,
    shown_anchors: list[dict[str, Any]],
    anchors: list[dict[str, Any]],
) -> list[tuple[int, dict[str, Any] | None]]:
    """Merge targets ranked against a sample of the anchors into all anchors.

    ``shown_anchors`` is the sample the model saw, a subsequence of ``anchors``.
    Target ranks are positions among the shown anchors and targets. In the full
    order every anchor keeps its place, and a target that follows a shown anchor
    is placed directly after it, ahead of the anchors that were not shown.
    """

    merged_shown = merge_neutral_ranking(rankings, anchors=shown_anchors)
    queue = [_row_id(row) for row in anchors]
    index = 0
    merged: list[tuple[int, dict[str, Any] | None]] = []
    for row_id, item in merged_shown:
        if item is not None:
            merged.append((row_id, item))
            continue
        while index < len(queue) and queue[index] != row_id:
            merged.append((queue[index], None))
            index += 1
        if index < len(queue):
            merged.append((row_id, None))
            index += 1
    merged.extend((row_id, None) for row_id in queue[index:])
    return merged


def neutral_rank_updates_from_payload(
    payload: dict[str, Any],
    *,
    anchors: list[dict[str, Any]],
    targets: list[dict[str, Any]],
    rank_run_id: int,
    model: str,
    prompt_filled: str,
    shown_anchors: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Map a neutral response to ``Database.apply_rank_updates`` rows.

    The merged position is written to the rank columns, ``impact_level`` to the
    impact column, ``reasoning``/``root_bug`` to their columns and the whole
    neutral ranking to the JSON response column. Reward and
    ``missing_from_prompt`` values are ``None`` so those columns stay NULL.
    """

    if shown_anchors is not None and len(shown_anchors) != len(anchors):
        # Input budget: the model ranked against a sample of the anchors.
        rankings = neutral_ranker_validator(anchors=shown_anchors, targets=targets)(payload)
        merged = merge_neutral_ranking_with_hidden_anchors(rankings, shown_anchors=shown_anchors, anchors=anchors)
    else:
        rankings = neutral_ranker_validator(anchors=anchors, targets=targets)(payload)
        merged = merge_neutral_ranking(rankings, anchors=anchors)
    now = datetime.now(timezone.utc)
    total = len(merged)
    updates: list[dict[str, Any]] = []
    for index, (row_id, item) in enumerate(merged, start=1):
        if item is None:
            updates.append(
                {
                    "id": row_id,
                    "bounty_rank": index,
                    "bounty_rank_total_issues": total,
                    "bounty_rank_run_id": rank_run_id,
                    "bounty_rank_model": model,
                    "bounty_rank_ts": now,
                }
            )
            continue
        response = {
            "ranker_mode": NEUTRAL_RANKER_MODE,
            **item,
            "rank": index,
            "requested_rank": int(item["rank"]),
        }
        updates.append(
            {
                "id": row_id,
                "bounty_rank_response": response,
                "bounty_rank": index,
                "bounty_rank_impact_level": str(item["impact_level"]),
                "bounty_rank_minimum_reward": None,
                "bounty_rank_maximum_reward": None,
                "bounty_rank_reasoning": str(item["reasoning"]),
                "rank_root_bug": str(item["root_bug"]),
                "bounty_rank_missing_from_prompt": None,
                "bounty_rank_total_issues": total,
                "bounty_rank_run_id": rank_run_id,
                "bounty_rank_model": model,
                "bounty_rank_ts": now,
                "bounty_rank_prompt_filled": prompt_filled,
            }
        )
    return updates


def severity_ranker_mode(scan: dict[str, Any]) -> str:
    """Return the scan's severity ranker mode (default ``bug_bounty``).

    The mode lives in the ``scans.severity_ranker_mode`` column; scans created
    before the column existed, or rows loaded without it, use the bug bounty
    ranker. Unknown values raise :class:`RankerConfigurationError` so the scan
    fails closed rather than silently ranking with another framing.
    """

    value = scan.get(SEVERITY_RANKER_MODE_COLUMN)
    if value is None or (isinstance(value, str) and not value.strip()):
        return BUG_BOUNTY_RANKER_MODE
    normalized = value.strip().lower() if isinstance(value, str) else None
    if normalized not in RANKER_MODES:
        raise RankerConfigurationError(
            f"configuration_error: unsupported severity ranker mode {value!r}; expected one of {', '.join(RANKER_MODES)}"
        )
    return normalized


def scan_target_context(scan: dict[str, Any]) -> str:
    """Target context block for a scan (repository, revision, scan context JSON)."""

    return (
        f"Repository: {scan['repo_full']}\n"
        f"Revision: {scan_revision(scan)}\n\n"
        f"Scan context JSON:\n{_compact_json(scan_context(scan))}"
    )


@dataclass(frozen=True)
class NeutralRankerBatch:
    """Everything post-processing needs to run one neutral ranker batch."""

    prompt: str
    anchors: list[dict[str, Any]]
    targets: list[dict[str, Any]]
    schema: dict[str, Any] = field(default_factory=neutral_ranker_schema)
    prompt_template: str = NEUTRAL_RANKER_PROMPT_TEMPLATE
    # Input budget: the anchors the prompt shows (``None``: all of them) and what was reduced.
    shown_anchors: list[dict[str, Any]] | None = None
    input_fit: dict[str, Any] | None = None

    def validate(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        shown = self.anchors if self.shown_anchors is None else self.shown_anchors
        return neutral_ranker_validator(anchors=shown, targets=self.targets)(payload)

    def updates(self, payload: dict[str, Any], *, rank_run_id: int, model: str) -> list[dict[str, Any]]:
        return neutral_rank_updates_from_payload(
            payload,
            anchors=self.anchors,
            targets=self.targets,
            rank_run_id=rank_run_id,
            model=model,
            prompt_filled=self.prompt,
            shown_anchors=self.shown_anchors,
        )


def ranker_batch_size_for_scan(scan: dict[str, Any], default: int) -> int:
    """Targets per ranker batch: smaller for neutral scans, ``default`` otherwise.

    Raises :class:`RankerConfigurationError` for an unknown mode.
    """

    if severity_ranker_mode(scan) == NEUTRAL_RANKER_MODE:
        return min(default, NEUTRAL_RANKER_BATCH_SIZE)
    return default


def fit_neutral_ranker_prompt(
    scan: dict[str, Any],
    anchors: list[dict[str, Any]],
    targets: list[dict[str, Any]],
    *,
    budget: int,
    allow_split: bool = True,
) -> FittedPrompt:
    """The neutral ranker prompt for a batch, reduced only as far as the input budget requires.

    Every ranked finding is an anchor of the next batch, so the prompt grows with the scan.
    """

    target_context = scan_target_context(scan)
    ranker_text = str(scan.get("severity_ranker") or "")

    def render(shown, batch, anchor_field_chars, target_field_chars):
        return build_neutral_ranker_prompt(
            target_context=target_context,
            ranker_text=ranker_text,
            anchors=shown,
            targets=batch,
            anchors_total=len(anchors),
            anchor_field_chars=anchor_field_chars,
            target_field_chars=target_field_chars,
        )

    return fit_anchor_target_prompt(render, anchors=anchors, targets=targets, budget=budget, allow_split=allow_split)


def neutral_ranker_batch_for_scan(
    scan: dict[str, Any],
    anchors: list[dict[str, Any]],
    targets: list[dict[str, Any]],
    *,
    max_prompt_chars: int | None = None,
    allow_split: bool = True,
) -> NeutralRankerBatch | None:
    """Return the neutral batch plan for a scan, or ``None`` in bug bounty mode.

    With ``max_prompt_chars`` the prompt is kept within that input budget: the batch may
    then hold only the first targets (unless ``allow_split`` is false) and show a sample
    of the anchors; ``NeutralRankerBatch.input_fit`` describes what was reduced.

    Raises :class:`RankerConfigurationError` for an unknown mode and
    :class:`~open_kritt_engine.input_budget.InputBudgetExceeded` when the prompt's fixed
    text alone exceeds ``max_prompt_chars``.
    """

    if severity_ranker_mode(scan) != NEUTRAL_RANKER_MODE:
        return None
    if max_prompt_chars is not None:
        fitted = fit_neutral_ranker_prompt(scan, anchors, targets, budget=max_prompt_chars, allow_split=allow_split)
        return NeutralRankerBatch(
            prompt=fitted.prompt,
            anchors=list(anchors),
            targets=fitted.targets,
            shown_anchors=fitted.anchors if fitted.report else None,
            input_fit=fitted.report,
        )
    prompt = build_neutral_ranker_prompt(
        target_context=scan_target_context(scan),
        ranker_text=str(scan.get("severity_ranker") or ""),
        anchors=anchors,
        targets=targets,
    )
    return NeutralRankerBatch(prompt=prompt, anchors=list(anchors), targets=list(targets))
