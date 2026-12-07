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
from .host_metrics import HostMetricsSampler
from .runtime_config import runtime_float

LOGGER = logging.getLogger("open_kritt_engine.concurrency")

METRICS_INTERVAL_SETTING = "ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS"
DEFAULT_METRICS_INTERVAL_SECONDS = 60.0
STATUS_FILENAME = "concurrency-status.json"
DB_CONNECTIONS_HIGH_SETTING = "ENGINE_ADAPTIVE_DB_CONNECTIONS_HIGH_PERCENT"
DB_CHECK_INTERVAL_SECONDS = 30.0
QUEUE_STATUSES = ("pending", "queued", "rate_limited", "prewarming_cache", "running", "post_processing")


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


class EngineConcurrency:
    """Controllers, sampler and monitor thread for one engine worker."""

    def __init__(
        self,
        worker,
        *,
        assessment_maximum: Callable[[], int],
        sampler: HostMetricsSampler | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.worker = worker
        config = getattr(worker, "config", None)
        self.data_dir = getattr(config, "data_dir", None)
        self.sampler = sampler or HostMetricsSampler(disk_path=self.data_dir)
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

    def collect(self, *, include_queue: bool = True) -> dict[str, Any]:
        self.runners.update()
        self.assessment.update()
        metrics = self.sampler.sample()
        with self._assessments_lock:
            assessments = {str(key): value for key, value in sorted(self._running_assessments.items()) if value > 0}
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "mode": concurrency_mode(self.data_dir),
            "host": metrics.as_dict(),
            "pools": {"runners": self.runners.snapshot(), "assessment": self.assessment.snapshot()},
            "database_connections": self.database_connections(),
            "engine_running_units": {"scans": self._scan_allocations(), "assessments": assessments},
        }
        payload["provider_account_gates"] = self._provider_account_gates()
        if include_queue:
            try:
                payload["queue"] = queue_counts(getattr(self.worker, "db", None))
            except Exception as exc:  # noqa: BLE001 - metrics are best effort
                payload["queue"] = {"error": type(exc).__name__}
        return payload

    def _provider_account_gates(self) -> list[dict[str, Any]] | None:
        """Root model calls per provider account against ENGINE_WORKERS_PER_ACCOUNT (anonymous)."""

        try:
            from .workspace import provider_account_gate_snapshot

            return provider_account_gate_snapshot(data_dir=self.data_dir)
        except Exception:  # noqa: BLE001 - metrics are best effort
            return None

    def emit(self) -> dict[str, Any]:
        payload = self.collect()
        LOGGER.info("concurrency_metrics %s", json.dumps(payload, sort_keys=True, default=str))
        path = status_path(self.data_dir)
        if path is not None:
            try:
                write_status_file(path, payload)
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
