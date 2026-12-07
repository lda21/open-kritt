"""Decisions from measurements: abort conditions, reservation safety, per-account advice, criteria."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Optional

from .stats import fmt_bytes, percentile

MIB = 1024 * 1024
GIB = 1024 * MIB


# -- abort conditions ------------------------------------------------------------------


@dataclass
class AbortLimits:
    throttle_events: int = 5  # provider throttles within the window
    refusal_events: int = 5  # safety/policy refusals within the window (never retried)
    window_seconds: float = 300.0
    min_mem_available_bytes: int = 2 * GIB
    min_disk_free_bytes: int = 25 * GIB
    max_db_connections_pct: float = 90.0
    max_failure_rate: float = 0.20
    min_finished_for_failure_rate: int = 10
    max_oom_kills: int = 2


@dataclass
class AbortState:
    throttles: list = field(default_factory=list)  # timestamps
    refusals: list = field(default_factory=list)
    finished: int = 0
    failed: int = 0


def check_abort(limits: AbortLimits, state: AbortState, sample: dict, now: float) -> Optional[str]:
    """Reason to abort and restore, or ``None``."""

    cutoff = now - limits.window_seconds
    throttles = [t for t in state.throttles if t >= cutoff]
    refusals = [t for t in state.refusals if t >= cutoff]
    if limits.throttle_events > 0 and len(throttles) >= limits.throttle_events:
        return f"provider throttle storm: {len(throttles)} throttles within {limits.window_seconds:.0f}s"
    if limits.refusal_events > 0 and len(refusals) >= limits.refusal_events:
        return f"safety/policy refusal spike: {len(refusals)} refusals within {limits.window_seconds:.0f}s"
    host = sample.get("host") or {}
    available = host.get("mem_available")
    if available is not None and available < limits.min_mem_available_bytes:
        return f"host memory available {fmt_bytes(available)} below floor {fmt_bytes(limits.min_mem_available_bytes)}"
    free = host.get("disk_free")
    if free is not None and free < limits.min_disk_free_bytes:
        return f"disk free {fmt_bytes(free)} below floor {fmt_bytes(limits.min_disk_free_bytes)}"
    db = sample.get("db") or {}
    pct = db.get("connections_pct")
    if pct is not None and pct > limits.max_db_connections_pct:
        return f"database connections at {pct:.0f}% of max_connections (limit {limits.max_db_connections_pct:.0f}%)"
    if state.finished >= limits.min_finished_for_failure_rate and state.finished > 0:
        rate = state.failed / state.finished
        if rate > limits.max_failure_rate:
            return f"job failure rate {rate:.0%} above {limits.max_failure_rate:.0%} ({state.failed}/{state.finished})"
    ooms = (sample.get("runners") or {}).get("oom_kills_total")
    if ooms is not None and limits.max_oom_kills >= 0 and ooms > limits.max_oom_kills:
        return f"{ooms} runner OOM kills (limit {limits.max_oom_kills})"
    return None


# -- reservation safety ----------------------------------------------------------------


def _round_up(value: float, step: int) -> int:
    return int(math.ceil(value / step) * step)


def reservation_analysis(
    peaks_bytes: list,
    *,
    reservation_mb: int,
    hard_cap_mb: int,
    host_total_bytes: Optional[int],
    reserve_gb: float,
    max_concurrency: int,
    large_repo_samples: int,
    min_large_samples: int = 20,
    min_samples: int = 30,
) -> dict:
    """Is the per-runner memory reservation safe, given measured runner peaks?"""

    peaks = [p for p in peaks_bytes if p]
    result: dict = {
        "samples": len(peaks),
        "large_repo_samples": large_repo_samples,
        "reservation_mb": reservation_mb,
        "hard_cap_mb": hard_cap_mb,
        "max_concurrency": max_concurrency,
        "lines": [],
        "recommendation": "inconclusive",
        "conclusive": False,
    }
    lines = result["lines"]
    if not peaks:
        lines.append("No runner memory peak was measured; nothing can be concluded.")
        return result
    p50 = percentile(peaks, 50)
    p95 = percentile(peaks, 95)
    peak_max = max(peaks)
    reservation = reservation_mb * MIB
    hard_cap = hard_cap_mb * MIB if hard_cap_mb > 0 else None
    result.update({"p50_bytes": p50, "p95_bytes": p95, "max_bytes": peak_max})
    lines.append(
        f"Runner peaks over {len(peaks)} runners: p50 {fmt_bytes(p50)}, p95 {fmt_bytes(p95)}, max {fmt_bytes(peak_max)}."
    )
    lines.append(
        f"p95 / reservation = {fmt_bytes(p95)} / {reservation_mb} MiB = {p95 / reservation:.2f}"
        if reservation
        else "No reservation is configured (0): the memory budget does not limit runners."
    )
    if hard_cap:
        lines.append(f"max / hard cap = {fmt_bytes(peak_max)} / {hard_cap_mb} MiB = {peak_max / hard_cap:.2f}")
    available = None
    if host_total_bytes:
        available = host_total_bytes - reserve_gb * GIB
        worst = max_concurrency * peak_max
        typical = max_concurrency * p95
        budget = max_concurrency * reservation
        result.update({"host_available_for_runners_bytes": available, "worst_case_sum_bytes": worst})
        lines.append(
            f"Host memory for runners = {fmt_bytes(host_total_bytes)} total - {reserve_gb:g} GiB reserve = {fmt_bytes(available)}."
        )
        lines.append(
            f"At {max_concurrency} concurrent runners: worst case {max_concurrency} x {fmt_bytes(peak_max)} = {fmt_bytes(worst)}"
            f" ({worst / available:.0%} of it); p95 case {max_concurrency} x {fmt_bytes(p95)} = {fmt_bytes(typical)}"
            f" ({typical / available:.0%}); budgeted {max_concurrency} x {reservation_mb} MiB = {fmt_bytes(budget)}."
        )

    reasons = []
    new_reservation = reservation_mb
    if reservation and p95 > reservation:
        new_reservation = _round_up(p95 * 1.2 / MIB, 64)
        reasons.append(
            f"p95 {fmt_bytes(p95)} exceeds the reservation: raise ENGINE_SCAN_RUNNER_MEMORY_RESERVATION_MB to "
            f"{new_reservation} (p95 x 1.2, rounded up to 64 MiB)"
        )
    new_cap = hard_cap_mb
    if hard_cap and peak_max > 0.9 * hard_cap:
        new_cap = _round_up(peak_max * 1.25 / MIB, 256)
        reasons.append(
            f"max {fmt_bytes(peak_max)} is above 90% of the hard cap: consider ENGINE_SCAN_RUNNER_MEMORY_MB={new_cap} "
            f"(max x 1.25, rounded up to 256 MiB)"
        )
    if available is not None and max_concurrency * peak_max > available:
        safe = int(available // peak_max) if peak_max else max_concurrency
        reasons.append(
            f"if every runner hit the measured max at once the host would be short: keep concurrency <= {safe} "
            f"or raise host memory; the hard cap {hard_cap_mb} MiB still bounds each runner"
        )
    result["recommended_reservation_mb"] = new_reservation
    result["recommended_hard_cap_mb"] = new_cap
    if reasons:
        result["recommendation"] = "raise"
        lines.extend(reasons)
    else:
        result["recommendation"] = "keep"
        lines.append(
            f"Keep the reservation at {reservation_mb} MiB: p95 and max fit, and the worst case fits the host."
        )

    conclusive = len(peaks) >= min_samples and large_repo_samples >= min_large_samples
    result["conclusive"] = conclusive
    if large_repo_samples < min_large_samples:
        lines.append(
            f"Too few large-repository jobs to conclude ({large_repo_samples} < {min_large_samples}): big code bases may "
            "need more memory than this sample shows. Treat the recommendation as provisional."
        )
    elif len(peaks) < min_samples:
        lines.append(f"Only {len(peaks)} runners were measured (< {min_samples}); treat the result as provisional.")
    return result


# -- per-account advice ----------------------------------------------------------------


def throughput_table(levels: list) -> list:
    """Rows with throughput per level and the marginal gain per added job."""

    rows = []
    previous = None
    base_per_job = None
    for level in sorted(levels, key=lambda x: x["level"]):
        tput = level.get("throughput_jobs_per_min")
        row = {
            "level": level["level"],
            "throughput_jobs_per_min": tput,
            "per_job": (tput / level["level"]) if tput is not None and level["level"] else None,
            "marginal_per_added_job": None,
            "scaling_efficiency": None,
        }
        if base_per_job is None and row["per_job"]:
            base_per_job = row["per_job"]
        if previous and tput is not None and previous.get("throughput_jobs_per_min") is not None:
            added = level["level"] - previous["level"]
            if added > 0:
                row["marginal_per_added_job"] = (tput - previous["throughput_jobs_per_min"]) / added
        if base_per_job and row["per_job"] is not None:
            row["scaling_efficiency"] = row["per_job"] / base_per_job
        rows.append(row)
        previous = row
    return rows


def account_limit_advice(
    levels: list,
    *,
    current_limit: int,
    linear_threshold: float = 0.8,
    cpu_headroom_pct: float = 75.0,
    min_mem_available_fraction: float = 0.25,
    max_psi: float = 10.0,
    max_db_pct: float = 60.0,
) -> dict:
    """Recommend raising the per-account limit only on clear evidence; never applies it."""

    table = throughput_table(levels)
    by_level = {lv["level"]: lv for lv in levels}
    rows = {r["level"]: r for r in table}
    checks = []
    top = current_limit
    previous_candidates = [lv for lv in sorted(by_level) if lv < top]
    prev = 12 if 12 in by_level else (previous_candidates[-1] if previous_candidates else None)

    def check(name: str, ok: Optional[bool], detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    if top not in by_level or prev is None:
        check("levels measured", False, f"need measurements at {current_limit} and a lower level such as 12")
    else:
        top_level, prev_level = by_level[top], by_level[prev]
        top_row, base = rows[top], table[0]
        marginal = top_row.get("marginal_per_added_job")
        base_per_job = base.get("per_job")
        linear = (
            marginal is not None
            and base_per_job is not None
            and base_per_job > 0
            and marginal >= linear_threshold * base_per_job
        )
        check(
            "near-linear scaling at the limit",
            linear,
            f"marginal {marginal if marginal is None else round(marginal, 3)} jobs/min per added job from {prev} to {top} "
            f"vs {linear_threshold:.0%} of the per-job rate at level {base['level']} "
            f"({None if base_per_job is None else round(base_per_job, 3)})",
        )
        throttles = (prev_level.get("throttle_events") or 0) + (top_level.get("throttle_events") or 0)
        check(
            "zero throttling at 12 and 15", throttles == 0, f"{throttles} provider throttle events at {prev} and {top}"
        )
        cpu = top_level.get("cpu_pct_p95")
        mem = top_level.get("mem_available_fraction_min")
        psi = max(top_level.get("psi_memory_some_max") or 0.0, top_level.get("psi_io_some_max") or 0.0)
        db = top_level.get("db_connections_pct_max")
        ooms = top_level.get("oom_kills") or 0
        headroom = (
            (cpu is None or cpu < cpu_headroom_pct)
            and (mem is None or mem >= min_mem_available_fraction)
            and psi < max_psi
            and (db is None or db < max_db_pct)
            and ooms == 0
        )
        check(
            "resource headroom at the limit",
            headroom,
            f"CPU p95 {cpu}, min memory available {mem}, PSI max {psi}, DB connections {db}%, OOM kills {ooms}",
        )
    raise_ok = bool(checks) and all(c["ok"] for c in checks)
    if raise_ok:
        suggestion = int(math.ceil(current_limit * 4 / 3))
        verdict = (
            f"Throughput still scales near-linearly at {current_limit} with no throttling and spare resources: a higher "
            f"per-account limit (for example {suggestion}) may help. This requires an operator decision; provider limits "
            "are unpublished. This tool never changes ENGINE_WORKERS_PER_ACCOUNT."
        )
    else:
        verdict = (
            f"Keep ENGINE_WORKERS_PER_ACCOUNT at {current_limit}: the evidence does not support raising it "
            "(see the failed checks)."
        )
    return {"raise_recommended": raise_ok, "verdict": verdict, "checks": checks, "table": table}


# -- pass / fail -------------------------------------------------------------------------


def criteria(
    *,
    integrity_ok: Optional[bool],
    oom_kills: int,
    longest_starvation_seconds: Optional[float],
    starvation_threshold_seconds: float,
    db_connections_pct_max: Optional[float],
    settings_restored: Optional[bool],
    gate_ok: Optional[bool] = None,
    resume_ok: Optional[bool] = None,
) -> list:
    def row(name, ok, detail):
        return {"criterion": name, "result": "n/a" if ok is None else ("PASS" if ok else "FAIL"), "detail": detail}

    out = [
        row("integrity (no lost or duplicated units, outputs parse)", integrity_ok, ""),
        row("no OOM kill", oom_kills == 0, f"{oom_kills} OOM-killed runner(s)"),
        row(
            "no starvation beyond threshold",
            None if longest_starvation_seconds is None else longest_starvation_seconds <= starvation_threshold_seconds,
            f"longest zero-running interval with queued work {longest_starvation_seconds}s "
            f"(threshold {starvation_threshold_seconds:.0f}s)",
        ),
        row(
            "DB connections < 80% of max_connections",
            None if db_connections_pct_max is None else db_connections_pct_max < 80.0,
            f"peak {db_connections_pct_max}%",
        ),
        row("settings restored", settings_restored, ""),
    ]
    if gate_ok is not None:
        out.append(row("per-account gate never exceeded", gate_ok, ""))
    if resume_ok is not None:
        out.append(row("checkpoint/resume (no unit run twice or lost)", resume_ok, ""))
    return out
