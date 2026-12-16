"""Engine wiring for adaptive concurrency, plus periodic structured metrics.

:class:`EngineConcurrency` owns one host-metrics sampler and two controllers:
``runners`` is the single host-wide budget that every unit (workflow,
post-processing and assessment job, of every scan) passes through, and
``assessment`` only sub-caps how many of those units are assessment jobs. The
assessment worker hook gates each unit through them. The ``runners`` maximum is
the engine's existing worker capacity: ``ENGINE_WORKER_COUNT`` limited by the
memory budget (``ENGINE_MEMORY_RESERVE_GB`` and
``ENGINE_SCAN_RUNNER_MEMORY_RESERVATION_MB``), both live settings.

Every ``ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS`` (default 60, ``0``
disables) a daemon thread logs one ``concurrency_metrics {json}`` line and
writes the same JSON to ``<data dir>/concurrency-status.json``, which the API
serves at ``GET /api/settings/concurrency``. No database schema is involved;
the queue figures come from read-only count queries.
"""

from __future__ import annotations

import collections
import json
import logging
import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .adaptive_concurrency import ConcurrencyController, concurrency_mode, load_adaptive_settings
from .host_metrics import DiskActivitySampler, HostMetricsSampler
from .operations_metrics import (
    ACTIVE_SCAN_STATUSES,
    SCAN_WORK,
    THROUGHPUT_WINDOW_SECONDS,
    ScanWorkRegistry,
    StatusHistory,
    bottleneck,
    build_estimates,
    history_sample,
)
from .runtime_config import runtime_float

LOGGER = logging.getLogger("open_kritt_engine.concurrency")

METRICS_INTERVAL_SETTING = "ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS"
DEFAULT_METRICS_INTERVAL_SECONDS = 60.0
STATUS_FILENAME = "concurrency-status.json"
DB_CONNECTIONS_HIGH_SETTING = "ENGINE_ADAPTIVE_DB_CONNECTIONS_HIGH_PERCENT"
DB_CHECK_INTERVAL_SECONDS = 30.0
# Optional figures the disk is provisioned for (for example a cloud volume's IOPS and
# MiB/s); when set, the Operations view shows disk activity against them. 0 = not set.
DISK_PROVISIONED_IOPS_SETTING = "ENGINE_DISK_PROVISIONED_IOPS"
DISK_PROVISIONED_THROUGHPUT_SETTING = "ENGINE_DISK_PROVISIONED_THROUGHPUT_MB"
QUEUE_STATUSES = ("pending", "queued", "rate_limited", "prewarming_cache", "running", "post_processing")


def _provider_account_stats(data_dir: str | None) -> dict[str, Any]:
    from .account_pool import account_availability, write_account_status
    from .workspace import provider_account_gate_stats

    stats = provider_account_gate_stats(data_dir=data_dir)
    try:
        # Counts and waits only (no account identifiers); per-account detail goes to
        # account-status.json for the Accounts page.
        stats["availability"] = account_availability(data_dir)
        write_account_status(data_dir)
    except Exception:  # noqa: BLE001 - metrics are best effort
        LOGGER.debug("account availability failed", exc_info=True)
    return stats


def _saved_history(path: Path | None) -> list[dict[str, Any]]:
    """History points from the previous status file, so a restart keeps the sparklines."""

    if path is None:
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    history = data.get("history") if isinstance(data, dict) else None
    return [point for point in history if isinstance(point, dict)] if isinstance(history, list) else []


def metrics_interval_seconds(data_dir: str | None) -> float:
    return runtime_float(
        METRICS_INTERVAL_SETTING, DEFAULT_METRICS_INTERVAL_SECONDS, data_dir=data_dir, minimum=0.0, maximum=86400.0
    )


def status_path(data_dir: str | None) -> Path | None:
    return Path(data_dir) / STATUS_FILENAME if data_dir else None


def write_status_file(path: Path, payload: dict[str, Any]) -> None:
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload, sort_keys=True, default=str) + "\n", encoding="utf-8")
    os.replace(tmp_path, path)


def database_connections(db) -> dict[str, int] | None:
    """Open server connections and ``max_connections``; ``None`` when unknown."""

    connect = getattr(db, "connect", None)
    if not callable(connect):
        return None
    with connect() as conn:
        row = conn.execute(
            "SELECT count(*) AS n, current_setting('max_connections')::int AS max FROM pg_stat_activity"
        ).fetchone()
        conn.commit()
    if not row or not row.get("max"):
        return None
    return {"open": int(row["n"]), "max": int(row["max"])}


def queue_counts(db) -> dict[str, Any]:
    """Read-only queue figures; an empty dict when the database is not reachable."""

    connect = getattr(db, "connect", None)
    if not callable(connect):
        return {}
    result: dict[str, Any] = {}
    with connect() as conn:
        rows = conn.execute(
            "SELECT status, count(*) AS n FROM public.scans WHERE status = ANY(%s) GROUP BY status",
            (list(QUEUE_STATUSES),),
        ).fetchall()
        result["scans_by_status"] = {row["status"]: int(row["n"]) for row in rows}
        rows = conn.execute(
            """
            SELECT scan_id, count(*) AS n FROM workflows.step_metadata
            WHERE status = 'running' GROUP BY scan_id ORDER BY scan_id
            """
        ).fetchall()
        result["running_step_jobs_by_scan"] = {str(row["scan_id"]): int(row["n"]) for row in rows}
        rows = conn.execute(
            """
            SELECT scan_id, count(*) AS n FROM workflows.post_process_metadata
            WHERE status = 'running' GROUP BY scan_id ORDER BY scan_id
            """
        ).fetchall()
        result["running_post_process_jobs_by_scan"] = {str(row["scan_id"]): int(row["n"]) for row in rows}
        try:
            rows = conn.execute(
                """
                SELECT j.assessment_id, j.stage, j.status, count(*) AS n
                FROM workflows.assessment_jobs j
                JOIN public.security_assessments a ON a.id = j.assessment_id
                WHERE a.status = 'running' AND j.kind <> 'plan' AND j.status IN ('pending', 'running')
                GROUP BY j.assessment_id, j.stage, j.status
                ORDER BY j.assessment_id, j.stage, j.status
                """
            ).fetchall()
        except Exception:  # noqa: BLE001 - assessments tables may be missing on old databases
            conn.rollback()
            rows = []
        assessments: dict[str, dict[str, Any]] = {}
        for row in rows:
            entry = assessments.setdefault(
                str(row["assessment_id"]), {"stage": row["stage"], "pending": 0, "running": 0}
            )
            entry[row["status"]] = entry.get(row["status"], 0) + int(row["n"])
        result["assessment_jobs"] = assessments
        conn.commit()
    return result


def _seconds_ago(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return round(max(0.0, float(value)), 1)
    except (TypeError, ValueError):
        return None


def operations_counts(db, *, window_seconds: float = THROUGHPUT_WINDOW_SECONDS) -> dict[str, Any]:
    """Read-only progress figures for the Operations view; an empty dict without a database.

    Per active scan: done, failed and running jobs, jobs completed in the window
    and when its first job started. Per running assessment: jobs done in its
    current stage and completed in the window. Across both: the average and p95
    run time of jobs completed in the window.
    """

    connect = getattr(db, "connect", None)
    if not callable(connect):
        return {}
    result: dict[str, Any] = {}
    window = int(window_seconds)
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT s.id::text AS scan_id, s.status AS status FROM public.scans s WHERE s.status = ANY(%s)
            """,
            (list(ACTIVE_SCAN_STATUSES),),
        ).fetchall()
        result["active_scans"] = {str(row.get("scan_id")): row.get("status") for row in rows if row.get("scan_id")}
        rows = conn.execute(
            """
            SELECT u.scan_id::text AS scan_id,
                   sum(u.done) AS done,
                   -- Units (job keys) that failed and never completed; a failure a retry or a
                   -- resume superseded is counted under ``retried``, not as a failure. One pass
                   -- grouped by unit key (no correlated lookup per failed row).
                   count(*) FILTER (WHERE u.has_failed AND NOT u.has_completed) AS failed,
                   count(*) FILTER (WHERE u.has_failed AND u.has_completed) AS retried,
                   sum(u.failed_attempts) AS failed_attempts,
                   sum(u.running) AS running,
                   sum(u.running_step) AS running_step,
                   sum(u.recent_completed) AS recent_completed,
                   sum(u.recent_completed_step) AS recent_completed_step,
                   extract(epoch FROM now() - min(u.first_started)) AS first_started_seconds_ago
            FROM (
                SELECT m.scan_id,
                       count(*) FILTER (WHERE m.status = 'completed') AS done,
                       bool_or(m.status = 'failed') AS has_failed,
                       bool_or(m.status = 'completed') AS has_completed,
                       count(*) FILTER (WHERE m.status = 'failed') AS failed_attempts,
                       count(*) FILTER (WHERE m.status = 'running') AS running,
                       count(*) FILTER (WHERE m.status = 'running' AND coalesce(m.kind, 'step') = 'step')
                           AS running_step,
                       count(*) FILTER (WHERE m.status = 'completed'
                                         AND m.updated_at >= now() - make_interval(secs => %s)) AS recent_completed,
                       count(*) FILTER (WHERE m.status = 'completed' AND coalesce(m.kind, 'step') = 'step'
                                         AND m.updated_at >= now() - make_interval(secs => %s))
                           AS recent_completed_step,
                       min(m.run_started_at) AS first_started
                FROM workflows.step_metadata m
                JOIN public.scans s ON s.id = m.scan_id
                WHERE s.status = ANY(%s)
                GROUP BY m.scan_id, coalesce(m.kind, 'step'), m.step_id, coalesce(m.prev_id, 0), m.prev_table,
                         coalesce(m.repeat_run, 1), m.post_script_id, m.batch_index
            ) u
            GROUP BY u.scan_id
            ORDER BY u.scan_id
            """,
            (window, window, list(ACTIVE_SCAN_STATUSES)),
        ).fetchall()
        result["scan_jobs"] = {
            str(row.get("scan_id")): {
                key: int(row.get(key) or 0)
                for key in (
                    "done",
                    "failed",
                    "retried",
                    "failed_attempts",
                    "running",
                    "running_step",
                    "recent_completed",
                    "recent_completed_step",
                )
            }
            | {"first_started_seconds_ago": _seconds_ago(row.get("first_started_seconds_ago"))}
            for row in rows
            if row.get("scan_id")
        }
        durations: list[tuple[int, float, float]] = []
        row = conn.execute(
            """
            SELECT count(*) AS n, avg(run_time_ms) AS avg_ms,
                   percentile_cont(0.95) WITHIN GROUP (ORDER BY run_time_ms) AS p95_ms
            FROM workflows.step_metadata
            WHERE status = 'completed' AND run_time_ms IS NOT NULL
              AND updated_at >= now() - make_interval(secs => %s)
            """,
            (window,),
        ).fetchone()
        if row and row.get("n"):
            durations.append((int(row["n"]), float(row.get("avg_ms") or 0), float(row.get("p95_ms") or 0)))
        try:
            rows = conn.execute(
                """
                SELECT j.assessment_id::text AS assessment_id,
                       count(*) FILTER (WHERE j.stage = a.stage AND j.status IN ('completed', 'skipped')) AS stage_done,
                       count(*) FILTER (WHERE j.status = 'failed') AS failed,
                       count(*) FILTER (WHERE j.status IN ('completed', 'skipped')
                                         AND j.finished_at >= now() - make_interval(secs => %s)) AS recent_completed,
                       extract(epoch FROM now() - min(j.started_at)) AS first_started_seconds_ago
                FROM workflows.assessment_jobs j
                JOIN public.security_assessments a ON a.id = j.assessment_id
                WHERE a.status = 'running' AND j.kind <> 'plan'
                GROUP BY j.assessment_id
                ORDER BY j.assessment_id
                """,
                (window,),
            ).fetchall()
            result["assessment_progress"] = {
                str(row.get("assessment_id")): {
                    "stage_done": int(row.get("stage_done") or 0),
                    "failed": int(row.get("failed") or 0),
                    "recent_completed": int(row.get("recent_completed") or 0),
                    "first_started_seconds_ago": _seconds_ago(row.get("first_started_seconds_ago")),
                }
                for row in rows
                if row.get("assessment_id")
            }
            row = conn.execute(
                """
                SELECT count(*) AS n, avg(run_time_ms) AS avg_ms,
                       percentile_cont(0.95) WITHIN GROUP (ORDER BY run_time_ms) AS p95_ms
                FROM workflows.assessment_jobs
                WHERE status = 'completed' AND kind = 'model' AND run_time_ms IS NOT NULL
                  AND finished_at >= now() - make_interval(secs => %s)
                """,
                (window,),
            ).fetchone()
            if row and row.get("n"):
                durations.append((int(row["n"]), float(row.get("avg_ms") or 0), float(row.get("p95_ms") or 0)))
        except Exception:  # noqa: BLE001 - assessments tables may be missing on old databases
            conn.rollback()
            result["assessment_progress"] = {}
        conn.commit()
    count = sum(n for n, _avg, _p95 in durations)
    result["job_durations"] = {
        "window_minutes": round(window / 60.0, 1),
        "completed": count,
        "avg_seconds": round(sum(n * avg for n, avg, _p95 in durations) / count / 1000.0, 1) if count else None,
        # With both scans and assessments the larger p95 is reported (an upper bound of the combined p95).
        "p95_seconds": round(max(p95 for _n, _avg, p95 in durations) / 1000.0, 1) if count else None,
    }
    return result


class EngineConcurrency:
    """Controllers, sampler and monitor thread for one engine worker."""

    def __init__(
        self,
        worker,
        *,
        assessment_maximum: Callable[[], int],
        sampler: HostMetricsSampler | None = None,
        disk_activity: DiskActivitySampler | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.worker = worker
        config = getattr(worker, "config", None)
        self.data_dir = getattr(config, "data_dir", None)
        self.sampler = sampler or HostMetricsSampler(disk_path=self.data_dir)
        # Sampled once per report, so its rates cover the time between two reports.
        self.disk_activity = disk_activity or DiskActivitySampler(self.data_dir)
        self.clock = clock
        self._db_lock = threading.Lock()
        self._db_checked_at = -DB_CHECK_INTERVAL_SECONDS
        self._db_connections: dict[str, int] | None = None
        self.runners = ConcurrencyController(
            "runners",
            settings_provider=lambda: load_adaptive_settings(
                self.data_dir, pool="runners", disk_floor_bytes=self._disk_floor()
            ),
            maximum_provider=self._runner_maximum,
            sampler=self.sampler,
            clock=clock,
            growth_blockers=self._database_blockers,
        )
        self.assessment = ConcurrencyController(
            "assessment",
            settings_provider=lambda: load_adaptive_settings(
                self.data_dir, pool="assessment", disk_floor_bytes=self._disk_floor()
            ),
            maximum_provider=assessment_maximum,
            sampler=self.sampler,
            clock=clock,
        )
        self._assessments_lock = threading.Lock()
        self._running_assessments: collections.Counter[int] = collections.Counter()
        self._monitor: threading.Thread | None = None
        self._monitor_stop = threading.Event()
        self.scan_work: ScanWorkRegistry = SCAN_WORK
        self.history = StatusHistory(initial=_saved_history(status_path(self.data_dir)))

    def _runner_maximum(self) -> int:
        capacity = getattr(self.worker, "runtime_memory_capacity", None)
        if callable(capacity):
            return int(capacity().effective_workers)
        count = getattr(self.worker, "runtime_worker_count", None)
        return int(count()) if callable(count) else 1

    def database_connections(self) -> dict[str, int] | None:
        """Cached connection figures (one cheap query per check interval at most)."""

        now = self.clock()
        with self._db_lock:
            if now - self._db_checked_at < DB_CHECK_INTERVAL_SECONDS:
                return self._db_connections
            self._db_checked_at = now
        try:
            connections = database_connections(getattr(self.worker, "db", None))
        except Exception:  # noqa: BLE001 - unknown is not a blocker
            connections = None
        with self._db_lock:
            self._db_connections = connections
        return connections

    def _database_blockers(self) -> list[str]:
        threshold = runtime_float(DB_CONNECTIONS_HIGH_SETTING, 80.0, data_dir=self.data_dir, minimum=1.0, maximum=100.0)
        connections = self.database_connections()
        if not connections:
            return []
        used = connections["open"] / connections["max"]
        if used * 100.0 >= threshold:
            return [f"database connections {connections['open']}/{connections['max']}"]
        return []

    def _disk_floor(self) -> int:
        reader = getattr(self.worker, "runtime_min_free_storage_bytes", None)
        try:
            return int(reader()) if callable(reader) else 0
        except Exception:  # noqa: BLE001
            return 0

    @contextmanager
    def assessment_unit(self, assessment_id: int) -> Iterator[None]:
        with self._assessments_lock:
            self._running_assessments[int(assessment_id)] += 1
        try:
            yield
        finally:
            with self._assessments_lock:
                self._running_assessments[int(assessment_id)] -= 1
                if self._running_assessments[int(assessment_id)] <= 0:
                    del self._running_assessments[int(assessment_id)]

    # -- metrics ------------------------------------------------------------------------

    def _scan_allocations(self) -> dict[str, int]:
        state = getattr(self.worker, "_scheduler_state", None)
        if not callable(state):
            return {}
        with state():
            allocations = dict(getattr(self.worker, "_scan_allocations", {}) or {})
        return {str(scan_id): int(count) for scan_id, count in sorted(allocations.items()) if count > 0}

    def _limits(self) -> dict[str, Any]:
        """Configured limits the bottleneck reason refers to (live settings, best effort)."""

        worker = self.worker
        limits: dict[str, Any] = {}

        def read(name: str, reader: Callable[[], Any]) -> None:
            try:
                limits[name] = reader()
            except Exception:  # noqa: BLE001 - a missing figure is left out
                pass

        for name, attribute in (
            ("worker_count", "runtime_worker_count"),
            ("max_concurrent_scans", "runtime_max_concurrent_scans"),
            ("max_workers_per_scan", "runtime_max_workers_per_scan"),
        ):
            method = getattr(worker, attribute, None)
            if callable(method):
                read(name, lambda method=method: int(method()))
        capacity = getattr(worker, "runtime_memory_capacity", None)
        if callable(capacity):
            read("memory_capacity_workers", lambda: int(capacity().effective_workers))
        storage = getattr(worker, "runtime_min_free_storage_bytes", None)
        if callable(storage):
            read("min_free_storage_gb", lambda: round(int(storage()) / 1024**3, 1))
        read("assessment_workers", lambda: int(self.assessment.maximum_provider()))
        for name, setting in (
            ("disk_provisioned_iops", DISK_PROVISIONED_IOPS_SETTING),
            ("disk_provisioned_throughput_mb", DISK_PROVISIONED_THROUGHPUT_SETTING),
        ):
            value = runtime_float(setting, 0.0, data_dir=self.data_dir, minimum=0.0)
            limits[name] = value if value > 0 else None
        read("workers_per_account", lambda: _provider_account_stats(self.data_dir)["limit_per_account"])
        settings = load_adaptive_settings(self.data_dir)
        limits["adaptive"] = {
            "minimum": settings.minimum,
            "interval_seconds": settings.interval_seconds,
            "cpu_high_percent": round(settings.cpu_high * 100, 1),
            "cpu_low_percent": round(settings.cpu_low * 100, 1),
            "memory_low_percent": round(settings.memory_low_fraction * 100, 1),
            "pressure_high_percent": settings.pressure_high,
            "throttle_cooldown_seconds": settings.throttle_cooldown_seconds,
            "db_connections_high_percent": runtime_float(
                DB_CONNECTIONS_HIGH_SETTING, 80.0, data_dir=self.data_dir, minimum=1.0, maximum=100.0
            ),
        }
        return limits

    def collect(self, *, include_queue: bool = True) -> dict[str, Any]:
        self.runners.update()
        self.assessment.update()
        metrics = self.sampler.sample()
        with self._assessments_lock:
            assessments = {str(key): value for key, value in sorted(self._running_assessments.items()) if value > 0}
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "interval_seconds": metrics_interval_seconds(self.data_dir),
            "mode": concurrency_mode(self.data_dir),
            "host": {**metrics.as_dict(), "disk_activity": self.disk_activity.sample()},
            "pools": {"runners": self.runners.snapshot(), "assessment": self.assessment.snapshot()},
            "database_connections": self.database_connections(),
            "engine_running_units": {"scans": self._scan_allocations(), "assessments": assessments},
        }
        try:
            payload["provider_accounts"] = _provider_account_stats(self.data_dir)
        except Exception:  # noqa: BLE001 - metrics are best effort
            payload["provider_accounts"] = None
        try:
            payload["limits"] = self._limits()
        except Exception:  # noqa: BLE001
            payload["limits"] = {}
        if include_queue:
            try:
                payload["queue"] = queue_counts(getattr(self.worker, "db", None))
            except Exception as exc:  # noqa: BLE001 - metrics are best effort
                payload["queue"] = {"error": type(exc).__name__}
            try:
                payload["progress"] = operations_counts(getattr(self.worker, "db", None))
            except Exception as exc:  # noqa: BLE001 - metrics are best effort
                payload["progress"] = {"error": type(exc).__name__}
        self._add_operations(payload)
        return payload

    def _add_operations(self, payload: dict[str, Any]) -> None:
        """Bottleneck reason and completion estimates (never raises)."""

        progress = payload.get("progress") or {}
        active = progress.get("active_scans") if isinstance(progress.get("active_scans"), dict) else None
        try:
            payload["scan_work"] = self.scan_work.snapshot(
                [int(scan_id) for scan_id in active] if active is not None else None
            )
        except Exception:  # noqa: BLE001
            payload["scan_work"] = {}
        try:
            payload["bottleneck"] = bottleneck(payload)
        except Exception:  # noqa: BLE001
            LOGGER.debug("bottleneck failed", exc_info=True)
            payload["bottleneck"] = None
        try:
            queue_assessments = (payload.get("queue") or {}).get("assessment_jobs") or {}
            assessment_progress = progress.get("assessment_progress") or {}
            assessment_jobs = {
                key: {**value, **assessment_progress.get(key, {})} for key, value in queue_assessments.items()
            }
            payload["estimates"] = build_estimates(
                scan_work=payload["scan_work"],
                scan_jobs=progress.get("scan_jobs") or {},
                assessment_jobs=assessment_jobs,
                active_scans=active or {},
            )
        except Exception:  # noqa: BLE001
            LOGGER.debug("estimates failed", exc_info=True)
            payload["estimates"] = None

    def emit(self) -> dict[str, Any]:
        payload = self.collect()
        LOGGER.info("concurrency_metrics %s", json.dumps(payload, sort_keys=True, default=str))
        self.history.append(history_sample(payload))
        path = status_path(self.data_dir)
        if path is not None:
            try:
                # The history goes to the status file only, not to the log line.
                write_status_file(path, {**payload, "history": self.history.points()})
            except OSError as exc:
                LOGGER.warning("could not write %s: %s", path, exc)
        return payload

    def start_monitor(self) -> None:
        if self._monitor is not None and self._monitor.is_alive():
            return
        self._monitor_stop.clear()
        self._monitor = threading.Thread(target=self._monitor_loop, name="concurrency-monitor", daemon=True)
        self._monitor.start()

    def stop_monitor(self) -> None:
        self._monitor_stop.set()

    def _monitor_loop(self) -> None:
        while True:
            interval = metrics_interval_seconds(self.data_dir)
            if interval > 0:
                try:
                    self.emit()
                except Exception:  # noqa: BLE001 - never stop the engine for metrics
                    LOGGER.warning("concurrency metrics failed", exc_info=True)
            if self._monitor_stop.wait(interval if interval > 0 else DEFAULT_METRICS_INTERVAL_SECONDS):
                return
