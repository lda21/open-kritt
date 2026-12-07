"""Small statistics helpers: percentiles, summaries, fairness and sparklines."""

from __future__ import annotations

import math
from typing import Iterable, Optional, Sequence

SPARK_CHARS = "▁▂▃▄▅▆▇█"


def _clean(values: Iterable[Optional[float]]) -> list:
    out = []
    for value in values:
        if value is None:
            continue
        try:
            number = float(value)
        except (TypeError, ValueError):
            continue
        if math.isfinite(number):
            out.append(number)
    return out


def percentile(values: Iterable[Optional[float]], pct: float) -> Optional[float]:
    """Linear-interpolation percentile (the same rule as numpy's default)."""

    data = sorted(_clean(values))
    if not data:
        return None
    if len(data) == 1:
        return data[0]
    pct = min(100.0, max(0.0, float(pct)))
    rank = (len(data) - 1) * pct / 100.0
    low = int(math.floor(rank))
    high = int(math.ceil(rank))
    if low == high:
        return data[low]
    return data[low] + (data[high] - data[low]) * (rank - low)


def summarize(values: Iterable[Optional[float]]) -> dict:
    data = _clean(values)
    if not data:
        return {"count": 0, "avg": None, "p50": None, "p95": None, "min": None, "max": None}
    return {
        "count": len(data),
        "avg": sum(data) / len(data),
        "p50": percentile(data, 50),
        "p95": percentile(data, 95),
        "min": min(data),
        "max": max(data),
    }


def jain_index(shares: Sequence[float]) -> Optional[float]:
    """Jain's fairness index: 1.0 is perfectly even, 1/n is one item taking all."""

    data = _clean(shares)
    if not data:
        return None
    total = sum(data)
    squares = sum(value * value for value in data)
    if squares <= 0:
        return None
    return (total * total) / (len(data) * squares)


def sparkline(
    values: Sequence[Optional[float]], *, width: int = 60, low: Optional[float] = None, high: Optional[float] = None
) -> str:
    """Text sparkline; values are bucket-averaged down to ``width`` characters."""

    if not values:
        return ""
    buckets: list = []
    if len(values) > width:
        size = len(values) / float(width)
        for index in range(width):
            chunk = _clean(values[int(index * size) : max(int(index * size) + 1, int((index + 1) * size))])
            buckets.append(sum(chunk) / len(chunk) if chunk else None)
    else:
        buckets = [None if v is None else float(v) for v in values]
    data = _clean(buckets)
    if not data:
        return " " * len(buckets)
    lo = min(data) if low is None else low
    hi = max(data) if high is None else high
    out = []
    for value in buckets:
        if value is None:
            out.append(" ")
            continue
        if hi <= lo:
            out.append(SPARK_CHARS[0])
            continue
        ratio = (min(max(value, lo), hi) - lo) / (hi - lo)
        out.append(SPARK_CHARS[min(len(SPARK_CHARS) - 1, int(round(ratio * (len(SPARK_CHARS) - 1))))])
    return "".join(out)


def longest_true_run(samples: Sequence[tuple]) -> float:
    """Longest time span over (timestamp, flag) samples during which flag stayed true."""

    longest = 0.0
    start = None
    last_t = None
    for t, flag in samples:
        if flag:
            if start is None:
                start = t
            longest = max(longest, t - start)
        else:
            if start is not None and last_t is not None:
                longest = max(longest, t - start)
            start = None
        last_t = t
    return longest


def fmt_bytes(value: Optional[float]) -> str:
    if value is None:
        return "n/a"
    value = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024 or unit == "TiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} TiB"


def fmt_num(value: Optional[float], digits: int = 1) -> str:
    if value is None:
        return "n/a"
    return f"{value:.{digits}f}"


def parse_ts(text) -> Optional[float]:
    """Epoch seconds from a PostgreSQL ``timestamptz::text`` or ISO-8601 string."""

    from datetime import datetime, timezone

    if text is None:
        return None
    if isinstance(text, (int, float)):
        return float(text)
    value = str(text).strip().replace(" ", "T", 1)
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    import re as _re

    match = _re.match(r"^(.*?)([+-]\d{2})(:?(\d{2}))?$", value)
    if match and "T" in match.group(1):
        value = f"{match.group(1)}{match.group(2)}:{match.group(4) or '00'}"
    frac = _re.match(r"^(.*\.)(\d+)(.*)$", value)
    if frac:
        value = f"{frac.group(1)}{(frac.group(2) + '000000')[:6]}{frac.group(3)}"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()
