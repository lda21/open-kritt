"""Operations figures derived from the concurrency status: bottleneck, estimates, history.

Everything here is read-only and best effort. It feeds the ``bottleneck``,
``estimates``, ``scan_work`` and ``history`` sections of
``concurrency-status.json`` (served by the API at ``GET /api/operations``):

* :func:`bottleneck` names the one limit that currently holds work back, in a
  fixed priority order, with the setting and value that applies.
* :func:`estimate_eta` turns remaining jobs and recent completions into an
  estimated time to completion. It never invents a remaining count: when the
  engine has not enumerated the remaining units yet (a later workflow depth,
  post-processing, a later assessment stage) the estimate says so and gives no
  completion time, only the time for the work that is already known.
* :class:`ScanWorkRegistry` remembers, per scan, the pending jobs the worker
  computed on its last pass (the worker calls :func:`record_scan_work`), so the
  monitor does not have to recompute the job graph.

No database schema is involved; no account identifiers, credentials or host
paths are recorded.
"""

from __future__ import annotations

import collections
import math
import threading
import time
from collections.abc import Iterable
from typing import Any

from .queue import repeat_runs

THROUGHPUT_WINDOW_SECONDS = 600.0
MIN_COMPLETIONS_FOR_ESTIMATE = 3
MIN_EFFECTIVE_WINDOW_SECONDS = 60.0
HISTORY_LENGTH = 120
SCAN_WORK_MAX_AGE_SECONDS = 3600.0
LAST_ASSESSMENT_STAGE = "report"

WAITING_SCAN_STATUSES = ("pending", "queued")
ACTIVE_SCAN_STATUSES = ("prewarming_cache", "running", "rate_limited", "post_processing")


# -- per-scan work registry ------------------------------------------------------------------


class ScanWorkRegistry:
    """Latest known pending work per scan, as computed by the worker's scheduling pass."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._lock = threading.Lock()
        self._entries: dict[int, dict[str, Any]] = {}

    def record(self, scan_id: int, entry: dict[str, Any]) -> None:
        with self._lock:
            self._entries[int(scan_id)] = {**entry, "_recorded_at": self.clock()}

    def forget(self, scan_id: int) -> None:
        with self._lock:
            self._entries.pop(int(scan_id), None)

    def snapshot(self, active_scan_ids: Iterable[int] | None = None) -> dict[str, dict[str, Any]]:
        now = self.clock()
        active = {int(scan_id) for scan_id in active_scan_ids} if active_scan_ids is not None else None
        result: dict[str, dict[str, Any]] = {}
        with self._lock:
            for scan_id in list(self._entries):
                entry = self._entries[scan_id]
                age = now - entry["_recorded_at"]
                if age > SCAN_WORK_MAX_AGE_SECONDS or (active is not None and scan_id not in active):
                    del self._entries[scan_id]
                    continue
                public = {key: value for key, value in entry.items() if not key.startswith("_")}
                public["recorded_seconds_ago"] = round(max(0.0, age), 1)
                result[str(scan_id)] = public
        return dict(sorted(result.items(), key=lambda item: int(item[0])))


SCAN_WORK = ScanWorkRegistry()


def describe_scan_work(
    *,
    phase: str,
    workflow: Any = None,
    scan: dict[str, Any] | None = None,
    jobs: list[Any] | None = None,
    claimed: set | None = None,
    completed: set | None = None,
) -> dict[str, Any]:
    """Summarise one scheduling pass: pending jobs and whether that count is final.

    The remaining count of the workflow phase is final only when every pending
    and running job is at the workflow's last depth and each task runs once:
    earlier depths still produce the units of later ones, and repeat runs are
    claimed one after another. Post-processing jobs are generated as earlier
    batches finish, so their remaining count is never known in advance.
    """

    if phase == "post_processing":
        return {
            "phase": "post_processing",
            "pending_jobs": None,
            "remaining_known": False,
            "unknown_reason": "post-processing jobs are generated as earlier batches finish",
        }
    if phase == "prewarming_cache":
        return {
            "phase": "prewarming",
            "pending_jobs": None,
            "remaining_known": False,
            "unknown_reason": "units are enumerated once the repository cache is ready",
        }
    jobs = list(jobs or [])
    steps = tuple(getattr(workflow, "steps", ()) or ())
    depths = sorted({int(getattr(step, "depth", 0)) for step in steps})
    last_depth = depths[-1] if depths else None
    depth_of_step = {int(getattr(step, "id", 0)): int(getattr(step, "depth", 0)) for step in steps}
    running_keys = set(claimed or set()) - set(completed or set())
    running_depths = sorted({depth_of_step[key[0]] for key in running_keys if key and key[0] in depth_of_step})
    pending_depths = sorted({int(getattr(job, "depth", 0)) for job in jobs})
    runs = repeat_runs(scan or {})
    reason = None
    if last_depth is None:
        reason = "workflow steps unknown"
    elif any(depth != last_depth for depth in (*pending_depths, *running_depths)):
        reason = "later workflow depths are enumerated from the results of earlier ones"
    elif runs > 1:
        reason = "repeat runs are claimed one after another"
    entry = {
        "phase": "workflow",
        "pending_jobs": len(jobs),
        "pending_depths": pending_depths,
        "running_depths": running_depths,
        "last_depth": last_depth,
        "remaining_known": reason is None,
        "unknown_reason": reason,
    }
    if reason is None:
        # Post-processing follows the workflow phase; its size is unknown until then.
        entry["scope"] = "workflow phase"
    return entry


def record_scan_work(
    scan_id: int,
    *,
    phase: str,
    workflow: Any = None,
    scan: dict[str, Any] | None = None,
    jobs: list[Any] | None = None,
    claimed: set | None = None,
    completed: set | None = None,
    registry: ScanWorkRegistry | None = None,
) -> None:
    """Worker hook: remember the pending work of one scan. Never raises."""

    try:
        entry = describe_scan_work(
            phase=str(phase or ""), workflow=workflow, scan=scan, jobs=jobs, claimed=claimed, completed=completed
        )
        (registry or SCAN_WORK).record(int(scan_id), entry)
    except Exception:  # noqa: BLE001 - metrics must never affect scheduling
        pass


# -- estimates ----------------------------------------------------------------------------------


def estimate_eta(
    *,
    remaining_jobs: int | None,
    completions: int,
    window_seconds: float,
    remaining_known: bool = True,
    unknown_reason: str | None = None,
    scope: str = "",
    min_completions: int = MIN_COMPLETIONS_FOR_ESTIMATE,
) -> dict[str, Any]:
    """Remaining jobs divided by observed throughput, with a rough range.

    ``completions`` jobs finished in the last ``window_seconds``. The range
    treats completions as a Poisson count (relative error about 1/sqrt(n)).
    ``eta_seconds`` is only set when ``remaining_known``; otherwise
    ``known_work_eta_seconds`` is the time for the already-known jobs alone, a
    lower bound, and ``unknown_reason`` says what is missing.
    """

    window = max(MIN_EFFECTIVE_WINDOW_SECONDS, float(window_seconds or 0.0))
    window_minutes = window / 60.0
    count = max(0, int(completions or 0))
    rate = count / window_minutes if count else 0.0
    result: dict[str, Any] = {
        "scope": scope,
        "remaining_jobs": remaining_jobs,
        "remaining_known": bool(remaining_known and remaining_jobs is not None),
        "completions_in_window": count,
        "window_minutes": round(window_minutes, 1),
        "jobs_per_minute": round(rate, 3),
        "eta_seconds": None,
        "eta_low_seconds": None,
        "eta_high_seconds": None,
        "known_work_eta_seconds": None,
        "unknown_reason": unknown_reason if not remaining_known else None,
        "basis": "",
    }
    if remaining_jobs is None:
        result["unknown_reason"] = unknown_reason or "remaining jobs not enumerated yet"
        result["basis"] = "remaining jobs unknown"
        return result
    remaining = max(0, int(remaining_jobs))
    result["remaining_jobs"] = remaining
    result["basis"] = f"{remaining} jobs remaining ÷ {rate:.2f} jobs/min over the last {window_minutes:.0f} min"
    if remaining == 0:
        if result["remaining_known"]:
            result.update(eta_seconds=0.0, eta_low_seconds=0.0, eta_high_seconds=0.0)
        result["known_work_eta_seconds"] = 0.0
        return result
    if count < max(1, min_completions):
        result["unknown_reason"] = (
            f"too few completed jobs in the last {window_minutes:.0f} min ({count}, need {min_completions})"
        )
        return result
    seconds = remaining / rate * 60.0
    spread = 1.0 / math.sqrt(count)
    low = remaining / (rate * (1.0 + spread)) * 60.0
    high = remaining / (rate * max(0.1, 1.0 - spread)) * 60.0
    result["known_work_eta_seconds"] = round(seconds, 1)
    if result["remaining_known"]:
        result.update(eta_seconds=round(seconds, 1), eta_low_seconds=round(low, 1), eta_high_seconds=round(high, 1))
    return result


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _effective_window(first_started_seconds_ago: Any, window_seconds: float) -> float:
    try:
        age = float(first_started_seconds_ago)
    except (TypeError, ValueError):
        return window_seconds
    return max(MIN_EFFECTIVE_WINDOW_SECONDS, min(window_seconds, age))


def build_estimates(
    *,
    scan_work: dict[str, dict[str, Any]],
    scan_jobs: dict[str, dict[str, Any]],
    assessment_jobs: dict[str, dict[str, Any]],
    active_scans: dict[str, str] | None = None,
    window_seconds: float = THROUGHPUT_WINDOW_SECONDS,
) -> dict[str, Any]:
    """Per-scan, per-assessment and overall estimates from the collected figures."""

    scans: dict[str, Any] = {}
    scan_ids = sorted({*scan_work, *scan_jobs, *(active_scans or {})}, key=lambda value: _int(value))
    for scan_id in scan_ids:
        work = scan_work.get(scan_id) or {}
        jobs = scan_jobs.get(scan_id) or {}
        status = (active_scans or {}).get(scan_id)
        if status == "post_processing" and work.get("phase") != "post_processing":
            work = describe_scan_work(phase="post_processing")
        phase = work.get("phase")
        in_workflow = phase == "workflow"
        running = _int(jobs.get("running_step" if in_workflow else "running"))
        pending = work.get("pending_jobs")
        if not work:
            remaining = None
            reason = "the engine has not scheduled this scan since it started"
            known = False
        elif pending is None:
            remaining = running if running else None
            reason = work.get("unknown_reason")
            known = False
        else:
            remaining = _int(pending) + running
            known = bool(work.get("remaining_known"))
            reason = work.get("unknown_reason")
        completions = _int(jobs.get("recent_completed_step" if in_workflow else "recent_completed"))
        scans[scan_id] = estimate_eta(
            remaining_jobs=remaining,
            completions=completions,
            window_seconds=_effective_window(jobs.get("first_started_seconds_ago"), window_seconds),
            remaining_known=known,
            unknown_reason=reason,
            scope=work.get("scope") or ("workflow phase" if in_workflow else "scan"),
        )
        scans[scan_id]["phase"] = phase or status

    assessments: dict[str, Any] = {}
    for assessment_id, entry in sorted(assessment_jobs.items(), key=lambda item: _int(item[0])):
        stage = entry.get("stage")
        remaining = _int(entry.get("pending")) + _int(entry.get("running"))
        last_stage = stage == LAST_ASSESSMENT_STAGE
        estimate = estimate_eta(
            remaining_jobs=remaining,
            completions=_int(entry.get("recent_completed")),
            window_seconds=_effective_window(entry.get("first_started_seconds_ago"), window_seconds),
            remaining_known=last_stage,
            unknown_reason=None if last_stage else "later stages are planned when this stage finishes",
            scope=f"{stage} stage" if stage else "current stage",
        )
        estimate["stage"] = stage
        assessments[assessment_id] = estimate

    items = [*scans.values(), *assessments.values()]
    overall_remaining = sum(_int(item.get("remaining_jobs")) for item in items)
    overall_completions = sum(_int(item.get("completions_in_window")) for item in items)
    all_known = bool(items) and all(item.get("remaining_known") for item in items)
    unknown = [item for item in items if not item.get("remaining_known")]
    rate = sum(float(item.get("jobs_per_minute") or 0.0) for item in items)
    # Each item's rate already uses its own effective window; express the sum over one window.
    overall_window = window_seconds if not rate else max(MIN_EFFECTIVE_WINDOW_SECONDS, overall_completions / rate * 60)
    overall = estimate_eta(
        remaining_jobs=overall_remaining if items else 0,
        completions=overall_completions,
        window_seconds=overall_window,
        remaining_known=all_known or not items,
        unknown_reason=(f"{len(unknown)} of {len(items)} running scans or assessments have unknown remaining work")
        if unknown
        else None,
        scope="all running scans and assessments",
    )
    return {
        "window_minutes": round(window_seconds / 60.0, 1),
        "scans": scans,
        "assessments": assessments,
        "overall": overall,
    }


# -- bottleneck -------------------------------------------------------------------------------

# Reason prefixes written by ConcurrencyController, mapped to a bottleneck, in priority order.
_REASON_RULES = (
    ("memory available", "host_memory", "Host memory", "ENGINE_ADAPTIVE_MEMORY_LOW_PERCENT", "memory_low_percent"),
    ("memory stall", "host_memory", "Host memory", "ENGINE_ADAPTIVE_PRESSURE_HIGH_PERCENT", "pressure_high_percent"),
    ("cpu", "host_cpu", "Host CPU", None, None),
    ("io stall", "disk_io", "Disk I/O pressure", "ENGINE_ADAPTIVE_PRESSURE_HIGH_PERCENT", "pressure_high_percent"),
    ("engine container", "engine_container", "Engine container limit", None, None),
    ("free disk", "disk_space", "Free disk close to the floor", "ENGINE_MIN_FREE_STORAGE_GB", "min_free_storage_gb"),
    (
        "database connections",
        "database_connections",
        "Database connections",
        "ENGINE_ADAPTIVE_DB_CONNECTIONS_HIGH_PERCENT",
        "db_connections_high_percent",
    ),
    ("job latency", "job_latency", "Job latency rising", None, None),
)


def _result(code: str, summary: str, detail: str = "", limit_name: str | None = None, limit_value: Any = None):
    limit = {"name": limit_name, "value": limit_value} if limit_name else None
    return {"code": code, "summary": summary, "detail": detail, "limit": limit}


def _demand(status: dict[str, Any]) -> dict[str, int]:
    pools = status.get("pools") or {}
    queue = status.get("queue") or {}
    by_status = queue.get("scans_by_status") or {}
    scan_work = status.get("scan_work") or {}
    assessment_jobs = queue.get("assessment_jobs") or {}
    return {
        "waiting_units": sum(_int((pools.get(name) or {}).get("waiting")) for name in ("runners", "assessment")),
        "account_waiting": _int((status.get("provider_accounts") or {}).get("waiting")),
        "pending_scan_jobs": sum(_int(entry.get("pending_jobs")) for entry in scan_work.values()),
        "pending_assessment_jobs": sum(_int(entry.get("pending")) for entry in assessment_jobs.values()),
        "waiting_scans": sum(_int(by_status.get(name)) for name in WAITING_SCAN_STATUSES),
        "rate_limited_scans": _int(by_status.get("rate_limited")),
        "post_processing_scans": _int(by_status.get("post_processing")),
    }


def _account_wait(accounts: dict[str, Any]) -> dict[str, Any] | None:
    """Work that waits because no enabled account has the model, access program and usage left."""

    availability = accounts.get("availability") if isinstance(accounts.get("availability"), dict) else {}
    waiting = [entry for entry in availability.get("waiting") or [] if isinstance(entry, dict)]
    if not waiting:
        return None
    longest = max(waiting, key=lambda entry: _int(entry.get("waiting_seconds")))
    program = longest.get("program")
    model = longest.get("model")
    provider = str(longest.get("provider") or "provider")
    wanted = f"an account with {program}" if program else "an account"
    totals = (availability.get("by_provider") or {}).get(provider) or {}
    detail = (
        f"{len(waiting)} model/access-program combination(s) wait"
        + (f" (longest: {model}" + (f" with {program}" if program else "") + ")" if model else "")
        + f"; {_int(totals.get('exhausted'))} of {_int(totals.get('configured'))} {provider} account(s) are out "
        f"of usage and {_int(totals.get('disabled'))} disabled. Waiting {round(_int(longest.get('waiting_seconds')) / 60)}"
        " min; the run is paused after the maximum wait."
    )
    return _result(
        "no_eligible_account",
        f"Out of usage: waiting for {wanted} and available usage",
        detail,
        "ENGINE_ACCOUNT_WAIT_MAX_SECONDS",
        availability.get("wait_max_seconds"),
    )


def bottleneck(status: dict[str, Any]) -> dict[str, Any]:
    """The one limit that currently holds work back, in plain language.

    Priority: no work at all; provider throttling backoff; the per-account
    provider gate; host or container pressure and growth blockers (memory, CPU,
    disk I/O, engine container, free disk, database connections, job latency);
    missing host metrics; the configured runner maximum; adaptive ramp-up; the
    assessment worker cap; the per-scan worker cap; the concurrent-scan limit.
    """

    pools = status.get("pools") or {}
    runners = pools.get("runners") or {}
    assessment = pools.get("assessment") or {}
    limits = status.get("limits") or {}
    adaptive = limits.get("adaptive") or {}
    accounts = status.get("provider_accounts") or {}
    demand = _demand(status)
    running = _int(runners.get("running"))
    target = _int(runners.get("target"))
    maximum = _int(runners.get("maximum"))
    has_demand = any(
        demand[key]
        for key in (
            "waiting_units",
            "account_waiting",
            "pending_scan_jobs",
            "pending_assessment_jobs",
            "waiting_scans",
            "rate_limited_scans",
        )
    )

    waiting_for_account = _account_wait(accounts)
    if waiting_for_account is not None:
        return waiting_for_account

    if not has_demand:
        if running <= 0 and not demand["post_processing_scans"]:
            return _result("no_queued_work", "No queued work", "Nothing is running or waiting.")
        return _result(
            "no_waiting_work",
            "No queued work beyond the running jobs",
            "Later workflow depths and post-processing are enumerated as the running jobs finish.",
        )

    for pool in (runners, assessment):
        if pool.get("backoff_active"):
            seconds = round(float(pool.get("backoff_remaining_seconds") or 0))
            kinds = ", ".join(sorted((pool.get("throttle_events_by_kind") or {}).keys())) or "throttle"
            return _result(
                "provider_throttling",
                f"Provider throttling (backing off, {seconds} s left)",
                f"The provider reported {kinds}; the {pool.get('pool', 'runner')} target is held at "
                f"{_int(pool.get('target'))} until the cooldown ends.",
                "ENGINE_ADAPTIVE_THROTTLE_COOLDOWN_SECONDS",
                adaptive.get("throttle_cooldown_seconds"),
            )
    if demand["rate_limited_scans"] and not (demand["waiting_units"] or demand["pending_scan_jobs"]):
        return _result(
            "provider_throttling",
            "Provider throttling (scans waiting for their retry time)",
            f"{demand['rate_limited_scans']} scan(s) were rate limited and resume automatically.",
        )

    if demand["account_waiting"] > 0:
        limit = accounts.get("limit_per_account")
        return _result(
            "provider_account_limit",
            "Per-account provider limit reached",
            f"{demand['account_waiting']} job(s) wait for a provider account slot; "
            f"{_int(accounts.get('accounts_at_limit'))} of {_int(accounts.get('accounts_in_use'))} "
            "account(s) in use are at the limit.",
            "ENGINE_WORKERS_PER_ACCOUNT",
            limit,
        )

    for pool in (runners, assessment):
        if pool.get("state") not in ("pressure", "holding"):
            continue
        reasons = [str(reason) for reason in pool.get("reasons") or []]
        for prefix, code, summary, setting, adaptive_key in _REASON_RULES:
            match = next((reason for reason in reasons if reason.lower().startswith(prefix)), None)
            if match is None:
                continue
            if code == "host_cpu":
                setting = (
                    "ENGINE_ADAPTIVE_CPU_HIGH_PERCENT"
                    if pool.get("state") == "pressure"
                    else "ENGINE_ADAPTIVE_CPU_LOW_PERCENT"
                )
                adaptive_key = "cpu_high_percent" if pool.get("state") == "pressure" else "cpu_low_percent"
            if code == "engine_container":
                setting = "ENGINE_ADAPTIVE_PRESSURE_HIGH_PERCENT" if "stall" in match else None
                adaptive_key = "pressure_high_percent" if "stall" in match else None
                if setting is None:
                    setting, value = "engine container memory limit", "90% used"
                else:
                    value = adaptive.get(adaptive_key)
            elif code == "disk_space":
                value = limits.get(adaptive_key)
            else:
                value = adaptive.get(adaptive_key) if adaptive_key else None
            action = "lowering" if pool.get("state") == "pressure" else "holding"
            return _result(code, summary, f"{match} ({action} the {pool.get('pool', 'runner')} target)", setting, value)

    if runners.get("state") == "fallback_no_metrics":
        return _result(
            "host_metrics_unavailable",
            "Host metrics unavailable",
            "Adaptive mode uses the configured maximum until host metrics can be read.",
            "ENGINE_WORKER_COUNT",
            maximum,
        )

    if maximum > 0 and running >= maximum:
        memory_workers = limits.get("memory_capacity_workers")
        worker_count = limits.get("worker_count")
        if isinstance(memory_workers, int) and isinstance(worker_count, int) and memory_workers < worker_count:
            detail = (
                f"All {maximum} runners are busy. The memory budget lowers ENGINE_WORKER_COUNT {worker_count} "
                f"to {memory_workers} (ENGINE_MEMORY_RESERVE_GB, ENGINE_SCAN_RUNNER_MEMORY_RESERVATION_MB)."
            )
            return _result("configured_maximum", "Configured maximum reached", detail, "memory budget", maximum)
        return _result(
            "configured_maximum",
            "Configured maximum reached",
            f"All {maximum} runners are busy.",
            "ENGINE_WORKER_COUNT",
            maximum,
        )

    if runners.get("mode") == "adaptive" and target < maximum and running >= target:
        return _result(
            "ramping_up",
            "Ramping up",
            f"Adaptive target {target} of {maximum}; it grows by one per interval while work waits.",
            "ENGINE_ADAPTIVE_INTERVAL_SECONDS",
            adaptive.get("interval_seconds"),
        )

    assessment_target = _int(assessment.get("target"))
    if demand["pending_assessment_jobs"] and assessment_target and _int(assessment.get("running")) >= assessment_target:
        return _result(
            "assessment_cap",
            "Assessment worker cap reached",
            f"{_int(assessment.get('running'))} assessment jobs run; the cap is {assessment_target}.",
            "ENGINE_ASSESSMENT_WORKERS",
            limits.get("assessment_workers", assessment_target),
        )

    per_scan_cap = _per_scan_cap(limits, maximum)
    allocations = (status.get("engine_running_units") or {}).get("scans") or {}
    scan_work = status.get("scan_work") or {}
    if per_scan_cap and any(
        _int(entry.get("pending_jobs")) > 0 and _int(allocations.get(scan_id)) >= per_scan_cap
        for scan_id, entry in scan_work.items()
    ):
        return _result(
            "per_scan_cap",
            "Per-scan worker cap reached",
            f"A scan with waiting jobs already uses {per_scan_cap} runners.",
            "ENGINE_MAX_WORKERS_PER_SCAN",
            limits.get("max_workers_per_scan"),
        )

    max_scans = _int(limits.get("max_concurrent_scans"))
    active = sum(
        _int((status.get("queue") or {}).get("scans_by_status", {}).get(name)) for name in ACTIVE_SCAN_STATUSES
    )
    if demand["waiting_scans"] and max_scans and active >= max_scans:
        return _result(
            "concurrent_scan_limit",
            "Concurrent-scan limit reached",
            f"{demand['waiting_scans']} scan(s) wait for one of {max_scans} scan slots.",
            "ENGINE_MAX_CONCURRENT_SCANS",
            max_scans,
        )

    return _result(
        "none",
        "No limit is holding work back",
        "Free runners pick up waiting work on their next poll.",
    )


def _per_scan_cap(limits: dict[str, Any], maximum: int) -> int:
    configured = _int(limits.get("max_workers_per_scan"))
    if maximum <= 0:
        return 0
    return min(maximum, configured) if configured > 0 else 0


# -- history -------------------------------------------------------------------------------------


def _percent(value: Any) -> float | None:
    try:
        return round(float(value) * 100.0, 1)
    except (TypeError, ValueError):
        return None


def history_sample(status: dict[str, Any]) -> dict[str, Any]:
    """One compact point for the UI sparklines."""

    pools = status.get("pools") or {}
    runners = pools.get("runners") or {}
    assessment = pools.get("assessment") or {}
    host = status.get("host") or {}
    available = host.get("memory_available_fraction")
    memory_used = None if available is None else _percent(1.0 - float(available))
    disk = host.get("disk_activity") if isinstance(host.get("disk_activity"), dict) else {}
    return {
        "timestamp": status.get("timestamp"),
        "target": runners.get("target"),
        "maximum": runners.get("maximum"),
        "running": runners.get("running"),
        "waiting": runners.get("waiting"),
        "jobs_per_minute": runners.get("jobs_per_minute"),
        "assessment_running": assessment.get("running"),
        "cpu_percent": _percent(host.get("cpu_utilization")),
        "memory_used_percent": memory_used,
        "io_pressure": host.get("io_pressure"),
        "io_pressure_avg60": host.get("io_pressure_avg60"),
        "disk_write_ops_per_second": disk.get("write_ops_per_second"),
        "disk_write_mb_per_second": disk.get("write_mb_per_second"),
        # What held work back at this report, for the "what held concurrency back" tally.
        "bottleneck": (status.get("bottleneck") or {}).get("code"),
    }


class StatusHistory:
    """Bounded in-memory history of :func:`history_sample` points (thread-safe)."""

    def __init__(self, maxlen: int = HISTORY_LENGTH, initial: Iterable[dict[str, Any]] = ()):
        self._lock = threading.Lock()
        self._points: collections.deque[dict[str, Any]] = collections.deque(maxlen=maxlen)
        for point in initial:
            if isinstance(point, dict):
                self._points.append(dict(point))

    def append(self, point: dict[str, Any]) -> None:
        with self._lock:
            self._points.append(point)

    def points(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._points)
