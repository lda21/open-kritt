"""Completion-order independent ordering of scan findings.

Findings are stored in the order their jobs finish, so their ``id`` and
insertion ``rank`` depend on which parallel job completed first. Anchored
post-processing (dedupe, ranking) cuts findings into batches; ordering those
batches by insertion would make batch membership depend on timing. This key
orders findings by their content instead, so the same set of findings always
forms the same batches whatever the number of parallel jobs. Ties (identical
content) fall back to ``id``, which is harmless because such findings are
interchangeable.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

_MISSING_LINE = 1 << 62


def _text(value: Any) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def _line(value: Any) -> int:
    if isinstance(value, bool):
        return _MISSING_LINE
    try:
        return int(value)
    except (TypeError, ValueError):
        return _MISSING_LINE


def _id(row: dict[str, Any]) -> int:
    try:
        return int(row.get("id") or 0)
    except (TypeError, ValueError):
        return 0


def finding_order_key(row: dict[str, Any]) -> tuple[str, int, str, str, int]:
    """Location first (related findings land in the same batch), then a content digest."""

    answer = row.get("json_answer") if isinstance(row.get("json_answer"), dict) else {}
    digest = hashlib.sha256(_text(answer).encode("utf-8")).hexdigest()
    return (
        _text(answer.get("file_path")),
        _line(answer.get("line")),
        _text(answer.get("vulnerability_type")),
        digest,
        _id(row),
    )


def stable_finding_order(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(rows, key=finding_order_key)
