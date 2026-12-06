"""Engine integration for security assessments.

Two small hooks in ``worker.py`` call into this module:

* ``Worker._run_loop`` calls :func:`run_pool_iteration` instead of
  ``run_scan_once``. Assessment jobs run on the existing worker threads, so they
  count against the same worker capacity, memory admission and storage checks
  as scans. Each thread alternates between scan work and assessment work when
  both are waiting, and at most ``ENGINE_ASSESSMENT_WORKERS`` threads (default
  1, ``0`` disables assessments) run assessment work at the same time, so
  assessments can neither starve nor crowd out scans.
* ``Worker.cleanup_orphaned_artifacts`` calls
  :func:`retain_assessment_artifacts` so artifact cleanup keeps the job and
  evidence workspaces and the member-scan checkout caches that pending,
  running or recently stopped assessments still need.
"""

from __future__ import annotations

import logging
import shutil
import threading
import time
from datetime import datetime
from typing import Any

from ..db import Database, now_utc
from ..runtime_config import runtime_int
from .db import PostgresAssessmentStore
from .processor import ASSESSMENT_WORKSPACE_ID_OFFSET, EVIDENCE_WORKSPACE_ID_OFFSET, AssessmentProcessor

LOGGER = logging.getLogger("open_kritt_engine.assessments")

ASSESSMENT_WORKERS_SETTING = "ENGINE_ASSESSMENT_WORKERS"
DEFAULT_ASSESSMENT_WORKERS = 1
MAX_ASSESSMENT_WORKERS = 64
CANDIDATES_PER_PASS = 5
ERROR_LOG_INTERVAL_SECONDS = 60.0


def assessments_supported(db: Any) -> bool:
    """Assessments need the PostgreSQL database (test doubles and other stores are skipped)."""

    return isinstance(db, Database)


class AssessmentScheduler:
    """Per-worker state for running assessment jobs on the scan worker threads."""

    def __init__(self, worker, *, store=None, processor: AssessmentProcessor | None = None):
        self.worker = worker
        self.store = store or PostgresAssessmentStore(worker.db)
        self.processor = processor or AssessmentProcessor(
            store=self.store, config=worker.config, engine_started_at=now_utc()
        )
        self._lock = threading.Lock()
        self._in_use = 0
        self._turn: dict[int, str] = {}
        self._last_error_log = 0.0

    def capacity(self) -> int:
        return runtime_int(
            ASSESSMENT_WORKERS_SETTING,
            DEFAULT_ASSESSMENT_WORKERS,
            data_dir=getattr(self.worker.config, "data_dir", None),
            minimum=0,
            maximum=MAX_ASSESSMENT_WORKERS,
        )

    def _acquire(self) -> bool:
        with self._lock:
            if self._in_use >= self.capacity():
                return False
            self._in_use += 1
            return True

    def _release(self) -> None:
        with self._lock:
            self._in_use = max(0, self._in_use - 1)

    def _storage_allows(self) -> bool:
        worker = self.worker
        required = int(worker.runtime_min_free_storage_bytes())
        if worker.runtime_ignore_low_storage() or required <= 0:
            return True
        try:
            return int(shutil.disk_usage(worker.config.data_dir).free) >= required
        except OSError:
            return False

    def run_once(self, worker_id: int) -> bool:
        worker = self.worker
        if self.capacity() <= 0 or not worker._worker_can_pick_job(worker_id):
            return False
        if not self._acquire():
            return False
        try:
            if not worker._memory_allows_new_runner() or not self._storage_allows():
                return False
            with self.store.connect() as conn:
                candidates = self.store.next_assessment_ids(conn, exclude=set(), limit=CANDIDATES_PER_PASS)
                conn.commit()
            for assessment_id in candidates:
                if self.processor.process_once({"id": assessment_id}, worker._harness_for_model_selection):
                    return True
            return False
        except Exception:  # noqa: BLE001 - assessment problems must never stop scan work
            now = time.monotonic()
            if now - self._last_error_log >= ERROR_LOG_INTERVAL_SECONDS:
                self._last_error_log = now
                LOGGER.exception("security assessment scheduling failed")
            return False
        finally:
            self._release()

    def iteration(self, worker_id: int) -> bool:
        """Alternate scan and assessment work on one worker thread."""

        prefer_assessment = self._turn.get(worker_id) == "assessment"
        if prefer_assessment and self.run_once(worker_id):
            self._turn[worker_id] = "scan"
            return True
        if self.worker.run_scan_once(worker_id=worker_id):
            self._turn[worker_id] = "assessment"
            return True
        if not prefer_assessment and self.run_once(worker_id):
            self._turn[worker_id] = "scan"
            return True
        return False


_SCHEDULER_LOCK = threading.Lock()


def scheduler_for(worker) -> AssessmentScheduler | None:
    if not assessments_supported(getattr(worker, "db", None)):
        return None
    with _SCHEDULER_LOCK:
        scheduler = getattr(worker, "_assessment_scheduler", None)
        if scheduler is None:
            scheduler = AssessmentScheduler(worker)
            worker._assessment_scheduler = scheduler
        return scheduler


def run_pool_iteration(worker, worker_id: int) -> bool:
    """Worker-loop hook: one unit of scan or assessment work. Falls back to scans only."""

    scheduler = scheduler_for(worker)
    if scheduler is None:
        return worker.run_scan_once(worker_id=worker_id)
    return scheduler.iteration(worker_id)


def retain_assessment_artifacts(
    db,
    conn,
    active_workspace_ids: set[int],
    retained_scan_ids: set[int],
    active_scans: list[dict[str, Any]],
    *,
    retain_finished_after: datetime,
    retain_inactive_after: datetime,
) -> list[dict[str, Any]]:
    """Cleanup hook: add what active assessments need; returns the extended active scan specs.

    ``active_workspace_ids`` and ``retained_scan_ids`` are extended in place. A
    query failure propagates so the cleanup pass is skipped rather than
    deleting workspaces an assessment still uses.
    """

    if not assessments_supported(db):
        return active_scans
    workspace_ids, scans = PostgresAssessmentStore(db).artifact_retention(
        conn,
        retain_finished_after=retain_finished_after,
        retain_inactive_after=retain_inactive_after,
        job_offset=ASSESSMENT_WORKSPACE_ID_OFFSET,
        evidence_offset=EVIDENCE_WORKSPACE_ID_OFFSET,
    )
    active_workspace_ids.update(workspace_ids)
    retained_scan_ids.update(int(scan["id"]) for scan in scans)
    known = {int(scan["id"]) for scan in active_scans}
    return [*active_scans, *(scan for scan in scans if int(scan["id"]) not in known)]
