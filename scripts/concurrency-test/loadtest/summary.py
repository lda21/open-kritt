"""Per-level and adaptive-phase summaries from samples (pure functions)."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Optional

from .stats import jain_index, longest_true_run, parse_ts, percentile, summarize

THROTTLE_BURST_GAP_SECONDS = 120.0


def _values(samples: list, *path):
    out = []
    for sample in samples:
        value = sample
        for key in path:
            value = value.get(key) if isinstance(value, dict) else None
            if value is None:
                break
        out.append(value)
    return out


def _max(values):
    data = [v for v in values if v is not None]
    return max(data) if data else None


def _min(values):
    data = [v for v in values if v is not None]
    return min(data) if data else None


def _avg(values):
    data = [v for v in values if v is not None]
    return sum(data) / len(data) if data else None


def fairness(samples: list, phase_start_epoch: Optional[float] = None) -> dict:
    """Running share, starvation and Jain's index across work items over the samples."""

    per_item_running = defaultdict(list)
    per_item_flags = defaultdict(list)
    shares = defaultdict(list)
    max_ready_wait = None
    for sample in samples:
        items = sample.get("items") or {}
        total = sum(i.get("running") or 0 for i in items.values())
        for key, item in items.items():
            demand = bool(item.get("has_queued_work"))
            running = item.get("running") or 0
            if demand or running:
                per_item_running[key].append(running)
            per_item_flags[key].append((sample["t"], demand and running == 0))
            if total:
                shares[key].append(running / total)
            ready_at = parse_ts(item.get("oldest_ready_at"))
            db_now = parse_ts(sample.get("db_now"))
            if ready_at is not None and db_now is not None:
                start = max(ready_at, phase_start_epoch or ready_at)
                wait = max(0.0, db_now - start)
                max_ready_wait = wait if max_ready_wait is None else max(max_ready_wait, wait)
    means = {key: sum(v) / len(v) for key, v in per_item_running.items() if v}
    starvation = {key: longest_true_run(flags) for key, flags in per_item_flags.items()}
    return {
        "items": sorted(per_item_flags),
        "mean_running_with_demand": means,
        "mean_share": {key: sum(v) / len(v) for key, v in shares.items() if v},
        "jain_index": jain_index(list(means.values())) if len(means) > 1 else None,
        "longest_zero_running_with_queued_work_seconds": starvation,
        "longest_starvation_seconds": max(starvation.values()) if starvation else None,
        "max_ready_job_wait_seconds": max_ready_wait,
    }


def throttle_bursts(audit: list, finished: list) -> list:
    """Group provider throttles into bursts and time each recovery.

    A burst ends after THROTTLE_BURST_GAP_SECONDS without a throttle; it has
    recovered when the next job completes successfully after its last throttle.
    """

    from .collector import is_throttle

    def when(record, key):
        value = parse_ts(record.get(key))
        return value if value is not None else record.get("observed_at")

    throttles = sorted(t for t in (when(e, "created_at") for e in audit if is_throttle(e)) if t is not None)
    successes = sorted(
        t
        for t in (
            when(e, "created_at")
            for e in audit
            if e.get("event") == "attempt_finished" and e.get("outcome") == "succeeded"
        )
        if t is not None
    )
    if not successes:
        successes = sorted(
            t for t in (when(f, "finished_at") for f in finished if f.get("status") == "completed") if t is not None
        )
    bursts = []
    for t in throttles:
        if t is None:
            continue
        if bursts and t - bursts[-1]["last"] <= THROTTLE_BURST_GAP_SECONDS:
            bursts[-1]["last"] = t
            bursts[-1]["events"] += 1
        else:
            bursts.append({"first": t, "last": t, "events": 1})
    for burst in bursts:
        after = [s for s in successes if s is not None and s > burst["last"]]
        burst["recover_seconds"] = (after[0] - burst["first"]) if after else None
        burst["duration_seconds"] = burst["last"] - burst["first"]
    return bursts


def summarize_window(
    *,
    samples: list,
    finished: list,
    audit: list,
    runners: list,
    start: float,
    end: float,
    measure_start: Optional[float] = None,
) -> dict:
    """Measures for samples in [start, end]; throughput over [measure_start, end]."""

    measure_start = start if measure_start is None else measure_start
    window = [s for s in samples if start <= s["t"] <= end]
    measured = [s for s in window if s["t"] >= measure_start]
    done = [f for f in finished if measure_start <= f["observed_at"] <= end]
    completed = [f for f in done if f["status"] == "completed"]
    minutes = max(1e-9, (end - measure_start) / 60.0)
    durations = [f["run_time_ms"] / 1000.0 for f in completed if f.get("run_time_ms")]
    attempts = [f["attempts"] for f in completed if f.get("attempts") is not None]
    events = [e for e in audit if start <= e["observed_at"] <= end]

    from .collector import is_refusal, is_throttle

    throttles = [e for e in events if is_throttle(e)]
    refusals = [e for e in events if is_refusal(e)]
    job_finished = Counter(e.get("status") for e in events if e.get("event") == "job_finished")
    in_runners = [r for r in runners if start <= r["first_seen"] <= end]
    peaks = [r["peak_bytes"] for r in in_runners if r.get("peak_bytes")]
    largest = max(in_runners, key=lambda r: r.get("peak_bytes") or 0) if in_runners else None
    mem_total = _max(_values(window, "host", "mem_total"))
    mem_avail_min = _min(_values(window, "host", "mem_available"))

    deferral_start = {}
    deferral_end = {}
    for sample in window:
        for key, item in (sample.get("items") or {}).items():
            deferral_start.setdefault(key, item.get("deferrals") or 0)
            deferral_end[key] = item.get("deferrals") or 0
    deferrals = sum(max(0, deferral_end[k] - deferral_start.get(k, 0)) for k in deferral_end)
    backoff_seconds = 0.0
    for previous, current in zip(window, window[1:]):
        engine = previous.get("engine") or {}
        if (engine.get("runners") or {}).get("backoff_active"):
            backoff_seconds += current["t"] - previous["t"]
    status_kinds: Counter = Counter()
    first_engine = next((s.get("engine") for s in window if s.get("engine")), None)
    last_engine = next((s.get("engine") for s in reversed(window) if s.get("engine")), None)
    if first_engine and last_engine:
        before = (first_engine.get("runners") or {}).get("throttle_events_by_kind") or {}
        after = (last_engine.get("runners") or {}).get("throttle_events_by_kind") or {}
        for kind, count in after.items():
            status_kinds[kind] = max(0, int(count) - int(before.get(kind, 0)))

    db_pct = _values(window, "db", "connections_pct")
    by_app_peak: dict = {}
    for sample in window:
        for app, states in ((sample.get("db") or {}).get("by_app") or {}).items():
            by_app_peak[app] = max(by_app_peak.get(app, 0), sum(states.values()))
    services_peak = {}
    for sample in window:
        for name, reading in (sample.get("services") or {}).items():
            if reading:
                services_peak[name] = max(
                    services_peak.get(name, 0), reading.get("peak") or reading.get("current") or 0
                )

    running = _values(measured, "running_units")
    cpu = _values(window, "host", "cpu_pct")
    return {
        "duration_seconds": end - start,
        "measured_seconds": end - measure_start,
        "completed_jobs": len(completed),
        "finished_by_status": dict(Counter(f["status"] for f in done)),
        "throughput_jobs_per_min": len(completed) / minutes,
        "job_duration_seconds": summarize(durations),
        "attempts_avg": _avg(attempts),
        "running_units": summarize(running),
        "runner_containers": summarize(_values(measured, "runners", "count")),
        "cpu_pct_p50": percentile(cpu, 50),
        "cpu_pct_p95": percentile(cpu, 95),
        "cpu_pct_max": _max(cpu),
        "load1_max": _max(_values(window, "host", "load1")),
        "load1_per_cpu_max": _max(_values(window, "host", "load1_per_cpu")),
        "mem_total_bytes": mem_total,
        "mem_used_max_bytes": _max(_values(window, "host", "mem_used")),
        "mem_available_min_bytes": mem_avail_min,
        "mem_available_fraction_min": (mem_avail_min / mem_total) if mem_total and mem_avail_min is not None else None,
        "swap_used_max_bytes": _max(_values(window, "host", "swap_used")),
        "disk_free_min_bytes": _min(_values(window, "host", "disk_free")),
        "disk_iops_avg": _avg(_values(window, "host", "disk", "iops")),
        "disk_iops_max": _max(_values(window, "host", "disk", "iops")),
        "disk_read_mb_s_max": _max(_values(window, "host", "disk", "read_mb_s")),
        "disk_write_mb_s_max": _max(_values(window, "host", "disk", "write_mb_s")),
        "disk_util_pct_avg": _avg(_values(window, "host", "disk", "util_pct")),
        "disk_util_pct_max": _max(_values(window, "host", "disk", "util_pct")),
        "psi_cpu_some_max": _max(_values(window, "host", "psi", "cpu_some")),
        "psi_memory_some_max": _max(_values(window, "host", "psi", "memory_some")),
        "psi_memory_full_max": _max(_values(window, "host", "psi", "memory_full")),
        "psi_io_some_max": _max(_values(window, "host", "psi", "io_some")),
        "runner_peak_bytes": summarize(peaks),
        "runner_count_measured": len(in_runners),
        "largest_runner": largest,
        "oom_kills": sum(1 for r in in_runners if r.get("oom_kill")),
        "service_peak_bytes": services_peak,
        "throttle_events": len(throttles),
        "throttles_by_kind": dict(Counter(e.get("error_code") or "rate_limited" for e in throttles)),
        "engine_throttles_by_kind": dict(status_kinds),
        "throttle_bursts": throttle_bursts(events, done),
        "refusals": len(refusals),
        "rate_limit_deferrals": deferrals,
        "backoff_seconds": backoff_seconds,
        "jobs_finished_by_status": dict(job_finished),
        "failure_rate": (job_finished.get("failed", 0) / sum(job_finished.values())) if job_finished else None,
        "db_connections_max": _max(_values(window, "db", "connections")),
        "db_connections_pct_max": _max(db_pct),
        "db_max_connections": _max(_values(window, "db", "max_connections")),
        "db_connections_by_app_peak": by_app_peak,
        "fairness": fairness(measured, phase_start_epoch=parse_ts(measured[0].get("db_now")) if measured else None),
        "series": {
            "running_units": _values(window, "running_units"),
            "cpu_pct": cpu,
            "mem_available": _values(window, "host", "mem_available"),
            "target": _values(window, "engine", "runners", "target"),
            "runner_containers": _values(window, "runners", "count"),
        },
    }


def adaptive_analysis(samples: list, maximum: int, throttle_times: list) -> dict:
    """Ramp time, reaction to throttles and pressure, and the per-account gate."""

    series = [(s["t"], (s.get("engine") or {}).get("runners") or {}) for s in samples]
    series = [(t, r) for t, r in series if r.get("target") is not None]
    out: dict = {"samples": len(series)}
    if not series:
        out["note"] = "the engine concurrency status was not available"
        return out
    start = samples[0]["t"]
    targets = [r["target"] for _, r in series]
    ramp = next((t - start for t, r in series if r["target"] >= maximum), None)
    out["ramp_to_max_seconds"] = ramp
    out["target_max"] = max(targets)
    out["target_min"] = min(targets)
    states = Counter(r.get("state") for _, r in series)
    out["states"] = dict(states)
    reasons = Counter(reason for _, r in series for reason in (r.get("reasons") or []))
    out["pressure_reasons"] = dict(reasons.most_common(10))
    reactions = []
    for when in throttle_times:
        before = [r["target"] for t, r in series if t <= when]
        if not before:
            continue
        pre = before[-1]
        lowered = next((t for t, r in series if t > when and r["target"] < pre), None)
        recovered = None
        if lowered is not None:
            recovered = next((t for t, r in series if t > lowered and r["target"] >= pre), None)
        reactions.append(
            {
                "throttle_at": when,
                "target_before": pre,
                "reaction_seconds": (lowered - when) if lowered is not None else None,
                "recover_seconds": (recovered - when) if recovered is not None else None,
            }
        )
    out["throttle_reactions"] = reactions
    gate_max: dict = {}
    gate_violations = []
    for sample in samples:
        for gate in (sample.get("engine") or {}).get("gates") or []:
            account = gate.get("account")
            gate_max[account] = max(gate_max.get(account, 0), int(gate.get("active") or 0))
            if int(gate.get("active") or 0) > int(gate.get("limit") or 0):
                gate_violations.append({"t": sample["t"], **gate})
    last_gates = next(
        ((s.get("engine") or {}).get("gates") for s in reversed(samples) if (s.get("engine") or {}).get("gates")), None
    )
    out["gate_active_max"] = gate_max
    out["gate_peak_since_engine_start"] = {g.get("account"): g.get("peak") for g in (last_gates or [])}
    out["gate_violations"] = gate_violations[:20]
    out["gate_ok"] = (
        None
        if not gate_max
        else (
            not gate_violations and all(int(g.get("peak") or 0) <= int(g.get("limit") or 0) for g in (last_gates or []))
        )
    )
    return out
