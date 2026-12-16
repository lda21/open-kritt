"""Engine integration for security assessments.

Two small hooks in ``worker.py`` call into this module:

* ``Worker._run_loop`` calls :func:`run_pool_iteration` instead of
  ``run_scan_once``. Assessment jobs run on the existing worker threads, so they
  count against the same worker capacity, memory admission and storage checks
  as scans. Each thread alternates between scan work and assessment work when
  both are waiting, and at most ``ENGINE_ASSESSMENT_WORKERS`` threads (default
  1, ``0`` disables assessments) run assessment work at the same time, so
  assessments can neither starve nor crowd out scans.
* Both kinds of unit pass through the engine's concurrency controllers
  (:mod:`open_kritt_engine.concurrency_monitor`). In the default ``fixed``
  mode they never refuse a unit; with ``ENGINE_CONCURRENCY_MODE=adaptive`` they
  keep the number of running units between the configured minimum and maximum
  according to host load and provider throttling.
* ``Worker.cleanup_orphaned_artifacts`` calls
  :func:`retain_assessment_artifacts` so artifact cleanup keeps the job and
  evidence workspaces and the member-scan checkout caches that pending,
  running or recently stopped assessments still need.

Verification runs (second opinions on assessment findings, see
:mod:`.verification_runner`) run on the same threads, with the same admission
checks and the same host-wide runner budget, as a third kind of work next to
scans and assessments. At most ``ENGINE_VERIFICATION_WORKERS`` threads (default
2, ``0`` disables verification runs) run verification jobs at the same time;
they do not use the assessment slots, so a verification run neither waits for
nor delays an assessment's own stages.
"""

from __future__ import annotations

import logging
import shutil
import threading
import time
from datetime import datetime
from typing import Any

from ..adaptive_concurrency import SlotGuard
from ..concurrency_monitor import EngineConcurrency
from ..db import Database, now_utc
from ..runtime_config import runtime_int
from .db import PostgresAssessmentStore
from .processor import ASSESSMENT_WORKSPACE_ID_OFFSET, EVIDENCE_WORKSPACE_ID_OFFSET, AssessmentProcessor
from .verification_runner import (
    VERIFICATION_EVIDENCE_WORKSPACE_OFFSET,
    VERIFICATION_JOB_WORKSPACE_OFFSET,
    VerificationProcessor,
    source_workspace_ids,
)
from .verification_store import PostgresVerificationStore

LOGGER = logging.getLogger("open_kritt_engine.assessments")

ASSESSMENT_WORKERS_SETTING = "ENGINE_ASSESSMENT_WORKERS"
DEFAULT_ASSESSMENT_WORKERS = 1
MAX_ASSESSMENT_WORKERS = 64
CANDIDATES_PER_PASS = 5
ERROR_LOG_INTERVAL_SECONDS = 60.0
# How often waiting assessments (launched with their scans) are checked for hand-off.
PROMOTION_INTERVAL_SECONDS = 5.0
VERIFICATION_WORKERS_SETTING = "ENGINE_VERIFICATION_WORKERS"
DEFAULT_VERIFICATION_WORKERS = 2
# After a pass found no verification job, threads look again after this long.
VERIFICATION_IDLE_SECONDS = 2.0


def assessments_supported(db: Any) -> bool:
    """Assessments need the PostgreSQL database (test doubles and other stores are skipped)."""

    return isinstance(db, Database)


class AssessmentScheduler:
    """Per-worker state for running assessment jobs on the scan worker threads."""

    def __init__(
        self,
        worker,
        *,
        store=None,
        processor: AssessmentProcessor | None = None,
        concurrency: EngineConcurrency | None = None,
        verifier: VerificationProcessor | None = None,
    ):
        self.worker = worker
        self.store = store or PostgresAssessmentStore(worker.db)
        self.processor = processor or AssessmentProcessor(
            store=self.store, config=worker.config, engine_started_at=now_utc()
        )
        self.concurrency = concurrency or EngineConcurrency(worker, assessment_maximum=self.configured_capacity)
        self._lock = threading.Lock()
        self._in_use = 0
        self._turn: dict[int, str] = {}
        self._last_error_log = 0.0
        self._last_promotion: float | None = None
        if verifier is None and store is None and assessments_supported(getattr(worker, "db", None)):
            verifier = VerificationProcessor(
                store=PostgresVerificationStore(worker.db),
                assessment_store=self.store,
                config=worker.config,
                catalog=self.processor.catalog,
                engine_started_at=self.processor.engine_started_at,
            )
        self.verifier = verifier
        self._verification_in_use = 0
        self._verification_idle_until = 0.0

    def configured_capacity(self) -> int:
        return runtime_int(
            ASSESSMENT_WORKERS_SETTING,
            DEFAULT_ASSESSMENT_WORKERS,
            data_dir=getattr(self.worker.config, "data_dir", None),
            minimum=0,
            maximum=MAX_ASSESSMENT_WORKERS,
        )

    def capacity(self) -> int:
        """Configured assessment workers; the adaptive target when adaptive mode is on."""

        configured = self.configured_capacity()
        controller = self.concurrency.assessment
        if configured <= 0 or not controller.adaptive:
            return configured
        return max(0, min(configured, controller.target()))

    def _acquire(self) -> bool:
        with self._lock:
            if self._in_use >= self.capacity():
                self.concurrency.assessment.note_waiting()
                return False
            self._in_use += 1
        self.concurrency.assessment.started()
        return True

    def _release(self, *, did_work: bool = False, duration_seconds: float | None = None) -> None:
        with self._lock:
            self._in_use = max(0, self._in_use - 1)
        self.concurrency.assessment.release(did_work=did_work, duration_seconds=duration_seconds)

    def _storage_allows(self) -> bool:
        worker = self.worker
        required = int(worker.runtime_min_free_storage_bytes())
        if worker.runtime_ignore_low_storage() or required <= 0:
            return True
        try:
            return int(shutil.disk_usage(worker.config.data_dir).free) >= required
        except OSError:
            return False

    def promote_waiting(self) -> int:
        """Hand assessments whose member scans finished over to processing; at most every few seconds."""

        promote = getattr(self.store, "promote_waiting_assessments", None)
        if promote is None:  # test doubles and older stores
            return 0
        now = time.perf_counter()
        with self._lock:
            if self._last_promotion is not None and now - self._last_promotion < PROMOTION_INTERVAL_SECONDS:
                return 0
            self._last_promotion = now
        try:
            with self.store.connect() as conn:
                rows = promote(conn)
                conn.commit()
        except Exception:  # noqa: BLE001 - promotion problems must never stop scan work
            LOGGER.warning("promoting waiting security assessments failed", exc_info=True)
            return 0
        for row in rows:
            LOGGER.info("security assessment %s: member scans finished, now %s", row["id"], row["status"])
        return len(rows)

    def run_once(self, worker_id: int) -> bool:
        worker = self.worker
        if self.capacity() <= 0 or not worker._worker_can_pick_job(worker_id):
            return False
        self.promote_waiting()
        if not self._acquire():
            return False
        started = self.concurrency.assessment.clock()
        did_work = False
        try:
            # Assessment units share the host-wide runner budget with scan units.
            with SlotGuard(self.concurrency.runners) as runner_slot:
                if not runner_slot.acquired:
                    return False
                did_work = runner_slot.did_work = self._run_assessment_unit()
                return did_work
        except Exception:  # noqa: BLE001 - assessment problems must never stop scan work
            now = time.monotonic()
            if now - self._last_error_log >= ERROR_LOG_INTERVAL_SECONDS:
                self._last_error_log = now
                LOGGER.exception("security assessment scheduling failed")
            return False
        finally:
            self._release(did_work=did_work, duration_seconds=self.concurrency.assessment.clock() - started)

    def _run_assessment_unit(self) -> bool:
        worker = self.worker
        if not worker._memory_allows_new_runner() or not self._storage_allows():
            return False
        with self.store.connect() as conn:
            candidates = self.store.next_assessment_ids(conn, exclude=set(), limit=CANDIDATES_PER_PASS)
            conn.commit()
        for assessment_id in candidates:
            with self.concurrency.assessment_unit(assessment_id):
                if self.processor.process_once({"id": assessment_id}, worker._harness_for_model_selection):
                    return True
        return False

    def run_scan_once(self, worker_id: int) -> bool:
        """One scan unit, admitted by the host-wide runner budget."""

        with SlotGuard(self.concurrency.runners) as slot:
            if not slot.acquired:
                return False
            slot.did_work = bool(self.worker.run_scan_once(worker_id=worker_id))
            return slot.did_work

    def verification_capacity(self) -> int:
        if self.verifier is None:
            return 0
        return runtime_int(
            VERIFICATION_WORKERS_SETTING,
            DEFAULT_VERIFICATION_WORKERS,
            data_dir=getattr(self.worker.config, "data_dir", None),
            minimum=0,
            maximum=MAX_ASSESSMENT_WORKERS,
        )

    def run_verification_once(self, worker_id: int) -> bool:
        """One verification job, admitted like assessment work but on its own slots."""

        worker = self.worker
        if self.verifier is None or time.monotonic() < self._verification_idle_until:
            return False
        if self.verification_capacity() <= 0 or not worker._worker_can_pick_job(worker_id):
            return False
        with self._lock:
            if self._verification_in_use >= self.verification_capacity():
                return False
            self._verification_in_use += 1
        try:
            with SlotGuard(self.concurrency.runners) as runner_slot:
                if not runner_slot.acquired:
                    return False
                if not worker._memory_allows_new_runner() or not self._storage_allows():
                    return False
                did_work = runner_slot.did_work = self.verifier.process_once(worker._harness_for_model_selection)
                if not did_work:
                    self._verification_idle_until = time.monotonic() + VERIFICATION_IDLE_SECONDS
                return did_work
        except Exception:  # noqa: BLE001 - verification problems must never stop scan or assessment work
            now = time.monotonic()
            if now - self._last_error_log >= ERROR_LOG_INTERVAL_SECONDS:
                self._last_error_log = now
                LOGGER.exception("verification run scheduling failed")
            return False
        finally:
            with self._lock:
                self._verification_in_use = max(0, self._verification_in_use - 1)

    def iteration(self, worker_id: int) -> bool:
        """Rotate scan, assessment and verification work on one worker thread."""

        turn = self._turn.get(worker_id)
        after_assessment = "verification" if self.verifier is not None else "scan"
        if turn == "verification":
            if self.run_verification_once(worker_id):
                self._turn[worker_id] = "scan"
                return True
            turn = "scan"
        prefer_assessment = turn == "assessment"
        if prefer_assessment and self.run_once(worker_id):
            self._turn[worker_id] = after_assessment
            return True
        if self.run_scan_once(worker_id):
            self._turn[worker_id] = "assessment"
            return True
        if not prefer_assessment and self.run_once(worker_id):
            self._turn[worker_id] = after_assessment
            return True
        if self._turn.get(worker_id) != "verification" and self.run_verification_once(worker_id):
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
            scheduler.concurrency.start_monitor()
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
    verification_ids, verification_scans = PostgresVerificationStore(db).active_workspace_ids(
        conn,
        retain_finished_after=retain_finished_after,
        retain_inactive_after=retain_inactive_after,
        job_offset=VERIFICATION_JOB_WORKSPACE_OFFSET,
        evidence_offset=VERIFICATION_EVIDENCE_WORKSPACE_OFFSET,
    )
    # A run's shared read-only source tree lives exactly as long as its evidence workspace.
    verification_ids = set(verification_ids) | source_workspace_ids(set(verification_ids))
    workspace_ids = set(workspace_ids) | set(verification_ids)
    scans = [*scans, *verification_scans]
    active_workspace_ids.update(workspace_ids)
    retained_scan_ids.update(int(scan["id"]) for scan in scans)
    known = {int(scan["id"]) for scan in active_scans}
    extra: list[dict[str, Any]] = []
    for scan in scans:
        if int(scan["id"]) not in known:
            known.add(int(scan["id"]))
            extra.append(scan)
    return [*active_scans, *extra]
