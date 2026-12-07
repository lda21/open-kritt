"""Input size budget for post-processing model prompts.

Model providers reject a turn whose input is too long (Codex: 1,048,576
characters, error ``input_too_large``). Post-processing prompts embed finding
data, and the dedupe and ranker prompts also embed every finding already
handled as an anchor, so they grow with the scan. This module keeps a prompt
under a configurable budget (``ENGINE_POST_PROCESS_MAX_INPUT_CHARS``) without
dropping a finding:

1. the unchanged prompt is used whenever it fits;
2. a batch whose targets are too large is split: the remaining targets stay
   pending and are handled by the next batch;
3. a single target that is too large on its own has its long fields cut, with
   an explicit marker;
4. anchors (context only) are shortened field by field and, when that is not
   enough, reduced to a subset.

Every reduction is described in a report that the caller records in the job
audit log. Sizes are measured in UTF-8 bytes, which is never smaller than a
count of characters or UTF-16 units, so the budget holds however the provider
counts.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .runtime_config import runtime_int

MAX_INPUT_CHARS_ENV = "ENGINE_POST_PROCESS_MAX_INPUT_CHARS"
DEFAULT_MAX_INPUT_CHARS = 900_000
MIN_MAX_INPUT_CHARS = 100_000
MAX_MAX_INPUT_CHARS = 1_000_000
# Room kept free for the bounded validation feedback a retry appends to the prompt.
RETRY_FEEDBACK_RESERVE_CHARS = 4_096
# Estimate for the parts added around a prompt once the job workspace exists (workspace
# context, selected skills). The exact size is checked again before the model is called.
PROMPT_WRAPPER_RESERVE_CHARS = 32_768
TRUNCATION_MARKER = "...[truncated: input budget]"
# Per-field limits tried in order. Anchors are context, so they are shortened first and
# further; target fields are only cut when a single target does not fit on its own.
ANCHOR_FIELD_LIMITS = (600, 300, 150, 80)
TARGET_FIELD_LIMITS = (2000, 1000, 400, 150, 50, 16)
EVENT_INPUT_BUDGET_APPLIED = "input_budget_applied"
INPUT_TOO_LARGE_CODE = "input_too_large"


class InputBudgetExceeded(ValueError):
    """The fixed parts of a prompt (instructions, configured rules) exceed the budget."""

    def __init__(self, *, size: int, budget: int):
        super().__init__(
            f"The prompt needs {size} characters without any finding detail, more than the input budget of {budget}."
        )
        self.size = size
        self.budget = budget


def max_input_chars(data_dir: str | None = None) -> int:
    """The configured input budget for one post-processing model call."""

    return runtime_int(
        MAX_INPUT_CHARS_ENV,
        DEFAULT_MAX_INPUT_CHARS,
        data_dir=data_dir,
        minimum=MIN_MAX_INPUT_CHARS,
        maximum=MAX_MAX_INPUT_CHARS,
    )


def prompt_size(text: str) -> int:
    """Conservative size of ``text``: its UTF-8 length."""

    return len((text or "").encode("utf-8", "surrogatepass"))


def truncate_text(text: str, max_chars: int) -> str:
    """Cut ``text`` to ``max_chars`` characters and append the truncation marker."""

    if len(text) <= max_chars:
        return text
    return text[: max(0, max_chars)] + TRUNCATION_MARKER


def compact_value(value: Any, max_chars: int) -> Any:
    """Shorten every string inside ``value`` (recursively) that is longer than ``max_chars``."""

    if isinstance(value, str):
        return truncate_text(value, max_chars)
    if isinstance(value, list):
        return [compact_value(item, max_chars) for item in value]
    if isinstance(value, dict):
        return {key: compact_value(item, max_chars) for key, item in value.items()}
    return value


def compact_item(item: dict[str, Any], max_chars: int | None) -> dict[str, Any]:
    """Limit each field of a prompt item to ``max_chars``; ``None`` leaves the item unchanged.

    A long string is cut with the marker. A list or object whose JSON text is too long is
    replaced by that text, cut with the marker. Numbers, booleans and ``id`` are kept.
    """

    if max_chars is None:
        return item
    out: dict[str, Any] = {}
    for key, value in item.items():
        if key == "id":
            out[key] = value
        elif isinstance(value, str):
            out[key] = truncate_text(value, max_chars)
        elif isinstance(value, list | dict):
            encoded = json.dumps(value, ensure_ascii=False, sort_keys=True)
            out[key] = value if len(encoded) <= max_chars else truncate_text(encoded, max_chars)
        else:
            out[key] = value
    return out


def sample_evenly(rows: list[Any], count: int) -> list[Any]:
    """Return ``count`` rows spread evenly over ``rows``, in order, always keeping the first and last."""

    total = len(rows)
    if count >= total:
        return list(rows)
    if count <= 0:
        return []
    if count == 1:
        return [rows[0]]
    indexes = sorted({round(position * (total - 1) / (count - 1)) for position in range(count)})
    return [rows[index] for index in indexes]


@dataclass(frozen=True)
class FittedPrompt:
    """A prompt within its budget, the rows it shows, and what was reduced (``None``: nothing)."""

    prompt: str
    anchors: list[dict[str, Any]]
    targets: list[dict[str, Any]]
    report: dict[str, Any] | None = None


# render(anchors, targets, anchor_field_limit, target_field_limit) -> prompt
RenderPrompt = Callable[[list[dict[str, Any]], list[dict[str, Any]], int | None, int | None], str]
# select(anchors, count, targets) -> at most ``count`` anchors, in their given order
SelectAnchors = Callable[[list[dict[str, Any]], int, list[dict[str, Any]]], list[dict[str, Any]]]


def _select_evenly(anchors: list[dict[str, Any]], count: int, targets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sample_evenly(anchors, count)


def fit_anchor_target_prompt(
    render: RenderPrompt,
    *,
    anchors: list[dict[str, Any]],
    targets: list[dict[str, Any]],
    budget: int,
    allow_split: bool = True,
    select_anchors: SelectAnchors = _select_evenly,
) -> FittedPrompt:
    """Fit an anchors-plus-targets prompt into ``budget``.

    The result always contains at least one target and never leaves a target out for
    good: with ``allow_split`` a batch is cut to its first targets and the caller keeps
    the others pending. ``allow_split=False`` keeps exactly the given targets (used once
    a batch has been claimed). Raises :class:`InputBudgetExceeded` only when the prompt
    does not fit with no anchors and the shortest target fields, which means its fixed
    text alone is over the budget.
    """

    budget = int(budget)
    prompt = render(anchors, targets, None, None)
    if prompt_size(prompt) <= budget:
        return FittedPrompt(prompt=prompt, anchors=list(anchors), targets=list(targets))

    # Targets first: they are the work of the batch. Splitting loses nothing, so a batch is
    # split as long as its targets alone take more than half of the budget.
    batch = list(targets)
    while allow_split and len(batch) > 1 and prompt_size(render([], batch, None, None)) > budget // 2:
        batch = batch[: (len(batch) + 1) // 2]
    target_limit: int | None = None
    smallest = 0
    for target_limit in (None, *TARGET_FIELD_LIMITS):
        smallest = prompt_size(render([], batch, None, target_limit))
        if smallest <= budget:
            break
    else:
        raise InputBudgetExceeded(size=smallest, budget=budget)

    # Anchors next: all of them with shorter fields, then as many as fit.
    shown = list(anchors)
    anchor_limit: int | None = None
    fitted: str | None = None
    for anchor_limit in (None, *ANCHOR_FIELD_LIMITS):
        candidate = render(shown, batch, anchor_limit, target_limit)
        if prompt_size(candidate) <= budget:
            fitted = candidate
            break
    if fitted is None:
        low, high = 0, len(anchors) - 1  # ``low`` anchors are known to fit
        shown, fitted = [], render([], batch, anchor_limit, target_limit)
        while low < high:
            middle = (low + high + 1) // 2
            selected = select_anchors(list(anchors), middle, batch)
            candidate = render(selected, batch, anchor_limit, target_limit)
            if prompt_size(candidate) <= budget:
                low, shown, fitted = middle, selected, candidate
            else:
                high = middle - 1

    report: dict[str, Any] = {
        "budget_chars": budget,
        "unreduced_prompt_chars": prompt_size(prompt),
        "prompt_chars": prompt_size(fitted),
        "anchors_total": len(anchors),
        "anchors_shown": len(shown),
        "anchor_field_limit_chars": anchor_limit if shown else None,
        "targets_offered": len(targets),
        "targets_in_batch": len(batch),
        "targets_left_for_later_batches": len(targets) - len(batch),
        "target_field_limit_chars": target_limit,
        "truncated_target_ids": [int(row["id"]) for row in batch] if target_limit is not None else [],
    }
    return FittedPrompt(prompt=fitted, anchors=shown, targets=batch, report=report)


def shrink_context_to_fit(
    context: dict[str, Any], render: Callable[[dict[str, Any]], str], *, budget: int
) -> tuple[dict[str, Any], str, dict[str, Any] | None]:
    """Shorten long values of a template context until ``render(context)`` fits ``budget``.

    Returns ``(context, prompt, report)``; ``report`` is ``None`` when nothing was cut.
    Raises :class:`InputBudgetExceeded` when the template does not fit even then.
    """

    prompt = render(context)
    original = prompt_size(prompt)
    if original <= budget:
        return context, prompt, None
    size = original
    for limit in (100_000, 20_000, 5_000, *TARGET_FIELD_LIMITS):
        shrunk = compact_value(context, limit)
        prompt = render(shrunk)
        size = prompt_size(prompt)
        if size <= budget:
            report = {
                "budget_chars": budget,
                "unreduced_prompt_chars": original,
                "prompt_chars": size,
                "context_value_limit_chars": limit,
            }
            return shrunk, prompt, report
    raise InputBudgetExceeded(size=size, budget=budget)
