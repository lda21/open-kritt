"""PostgreSQL storage for verification runs (second opinions on assessment findings).

Tables (``database/init/045_assessment_finding_verifications.sql``):
``workflows.assessment_verification_runs`` (one row per run) and
``workflows.assessment_finding_verifications`` (one row per run and finding:
the job and its result).

The only write to ``public.security_assessments`` is the ``verifications`` key
of the stored report (:meth:`store_report_section`). Nothing here writes to
``workflows.assessment_findings`` or ``workflows.assessment_jobs``.
"""

from __future__ import annotations

import logging
import random
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any, TypeVar

from psycopg import errors as pg_errors
from psycopg.types.json import Jsonb

from .db import FINDING_COLUMNS
from .verification import DEFAULT_MAX_JOBS, MAX_JOBS, REPORT_KEY, UNRATED_LEVEL, normalize_filter

RUN_COLUMNS = (
    "id, assessment_id, status, model, model_provider, harness, thinking_effort, access_program, filter, max_jobs, "
    "planned_count, summary, error, created_at, updated_at, started_at, completed_at"
)
JOB_COLUMNS = (
    "id, run_id, assessment_id, finding_id, provider, model, access_program, original_verdict, "
    "original_impact_level, original_cwe, status, verdict, agreement, validation, attempts, available_at, "
    "rate_limit_deferrals, prompt_sha256, error, raw_token_usage, run_time_ms, harness, started_at, finished_at, "
    "second_impact_level, level_rationale, level_agreement, level_delta, level_issue"
)
JOB_UPDATE_FIELDS = frozenset(
    {
        "status",
        "verdict",
        "agreement",
        "second_impact_level",
        "level_rationale",
        "level_agreement",
        "level_delta",
        "level_issue",
        "validation",
        "attempts",
        "available_at",
        "rate_limit_deferrals",
        "prompt_sha256",
        "prompt_filled",
        "error",
        "raw_token_usage",
        "run_time_ms",
        "model",
        "harness",
        "started_at",
        "finished_at",
    }
)
JSON_FIELDS = frozenset({"validation", "raw_token_usage"})
# Selection of verification targets, mirrored by the backend (backend/src/lib/assessmentVerifications.js):
# canonical findings whose impact level (``unrated`` = none) and primary verdict are in the filter.
# A transaction that loses a deadlock (or a serialization conflict) is rolled back by PostgreSQL and
# run again from the start, a few times, after a short jittered pause (many workers update the same
# run's rows at once).
TRANSACTION_RETRIES = 3
TRANSACTION_RETRY_BASE_SECONDS = 0.05
RETRYABLE_TRANSACTION_ERRORS = (pg_errors.DeadlockDetected, pg_errors.SerializationFailure)

LOGGER = logging.getLogger("open_kritt_engine.assessments.verification")
_T = TypeVar("_T")

TARGETS_SQL = """
    SELECT id, validation_verdict, impact_level, cwe, rank
    FROM workflows.assessment_findings
    WHERE assessment_id = %(assessment_id)s
      AND is_canonical IS NOT FALSE
      AND validation_verdict = ANY(%(verdicts)s)
      AND (impact_level = ANY(%(levels)s) OR (impact_level IS NULL AND %(unrated)s))
    ORDER BY CASE impact_level
                 WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3
                 WHEN 'informational' THEN 4 ELSE 5 END,
             rank ASC NULLS LAST, id ASC
"""


class VerificationLimitExceeded(ValueError):
    """More findings match than the run may verify."""


class PostgresVerificationStore:
    def __init__(self, database):
        self.database = database

    def connect(self):
        return self.database.connect()

    def transaction(self, work: Callable[[Any], _T], *, sleep: Callable[[float], None] = time.sleep) -> _T:
        """Run ``work(conn)`` in one transaction and commit it; retried from the start after a deadlock.

        ``work`` must only touch the database (it may run more than once). Other errors are raised at once.
        """

        attempt = 0
        while True:
            attempt += 1
            try:
                with self.connect() as conn:
                    result = work(conn)
                    conn.commit()
                    return result
            except RETRYABLE_TRANSACTION_ERRORS as exc:
                if attempt > TRANSACTION_RETRIES:
                    raise
                delay = TRANSACTION_RETRY_BASE_SECONDS * attempt * (1.0 + random.random())
                LOGGER.info(
                    "verification transaction retried after %s (attempt %s of %s)",
                    type(exc).__name__,
                    attempt,
                    TRANSACTION_RETRIES,
                )
                sleep(delay)

    # -- runs -------------------------------------------------------------------

    def select_targets(self, conn, assessment_id: int, run_filter: dict[str, Any]) -> list[dict[str, Any]]:
        selected = normalize_filter(run_filter)
        return conn.execute(
            TARGETS_SQL,
            {
                "assessment_id": assessment_id,
                "verdicts": selected["verdicts"],
                "levels": [level for level in selected["impact_levels"] if level != UNRATED_LEVEL],
                "unrated": UNRATED_LEVEL in selected["impact_levels"],
            },
        ).fetchall()

    def create_run(
        self,
        conn,
        assessment_id: int,
        *,
        model: str,
        model_provider: str,
        harness: str,
        thinking_effort: str,
        access_program: str | None,
        run_filter: dict[str, Any],
        max_jobs: int = DEFAULT_MAX_JOBS,
    ) -> dict[str, Any]:
        """Create a run and fix its targets (the backend's create action, for tools and tests)."""

        if not 1 <= int(max_jobs) <= MAX_JOBS:
            raise ValueError(f"max_jobs must be between 1 and {MAX_JOBS}")
        targets = self.select_targets(conn, assessment_id, run_filter)
        if len(targets) > int(max_jobs):
            raise VerificationLimitExceeded(f"{len(targets)} findings match; the run may verify at most {max_jobs}")
        run = conn.execute(
            f"""
            INSERT INTO workflows.assessment_verification_runs
                (assessment_id, status, model, model_provider, harness, thinking_effort, access_program, filter,
                 max_jobs, planned_count)
            VALUES (%s, 'pending', %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING {RUN_COLUMNS}
            """,
            (
                assessment_id,
                model,
                model_provider,
                harness,
                thinking_effort,
                access_program,
                Jsonb(normalize_filter(run_filter)),
                int(max_jobs),
                len(targets),
            ),
        ).fetchone()
        for target in targets:
            conn.execute(
                """
                INSERT INTO workflows.assessment_finding_verifications
                    (run_id, assessment_id, finding_id, provider, model, access_program, original_verdict,
                     original_impact_level, original_cwe)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    run["id"],
                    assessment_id,
                    target["id"],
                    model_provider,
                    model,
                    access_program,
                    target["validation_verdict"],
                    target["impact_level"],
                    target["cwe"],
                ),
            )
        return run

    def load_run(self, conn, run_id: int) -> dict[str, Any] | None:
        return conn.execute(
            f"SELECT {RUN_COLUMNS} FROM workflows.assessment_verification_runs WHERE id = %s", (run_id,)
        ).fetchone()

    def lock_run(self, conn, run_id: int) -> dict[str, Any] | None:
        return conn.execute(
            f"SELECT {RUN_COLUMNS} FROM workflows.assessment_verification_runs WHERE id = %s FOR UPDATE", (run_id,)
        ).fetchone()

    def load_runs(self, conn, assessment_id: int) -> list[dict[str, Any]]:
        return conn.execute(
            f"SELECT {RUN_COLUMNS} FROM workflows.assessment_verification_runs WHERE assessment_id = %s ORDER BY id",
            (assessment_id,),
        ).fetchall()

    def mark_run_running(self, conn, run_id: int) -> None:
        conn.execute(
            """
            UPDATE workflows.assessment_verification_runs
            SET status = 'running', error = NULL, started_at = coalesce(started_at, now()), updated_at = now()
            WHERE id = %s AND status = 'pending'
            """,
            (run_id,),
        )

    def finish_run(self, conn, run_id: int, *, status: str, summary: dict[str, Any], error: str | None = None):
        """Complete, stop or fail a run that is still active; returns whether it changed."""

        row = conn.execute(
            """
            UPDATE workflows.assessment_verification_runs
            SET status = %s, summary = %s, error = %s, updated_at = now(),
                completed_at = CASE WHEN %s = 'completed' THEN now() ELSE completed_at END
            WHERE id = %s AND status IN ('pending', 'running')
            RETURNING id
            """,
            (status, Jsonb(summary), error, status, run_id),
        ).fetchone()
        return row is not None

    def store_summary(self, conn, run_id: int, summary: dict[str, Any]) -> None:
        conn.execute(
            "UPDATE workflows.assessment_verification_runs SET summary = %s, updated_at = now() WHERE id = %s",
            (Jsonb(summary), run_id),
        )

    def idle_active_runs(self, conn) -> list[int]:
        """Active runs without an open job (all done): they are completed by the runner."""

        rows = conn.execute(
            """
            SELECT r.id FROM workflows.assessment_verification_runs r
            WHERE r.status IN ('pending', 'running')
              AND NOT EXISTS (
                  SELECT 1 FROM workflows.assessment_finding_verifications v
                  WHERE v.run_id = r.id AND v.status IN ('pending', 'running')
              )
            ORDER BY r.id
            LIMIT 20
            """
        ).fetchall()
        return [int(row["id"]) for row in rows]

    # -- jobs -------------------------------------------------------------------

    def requeue_orphaned_jobs(self, conn, *, started_before: datetime) -> int:
        """Jobs left ``running`` by an engine that stopped: pending again (checkpoint/resume)."""

        rows = conn.execute(
            """
            UPDATE workflows.assessment_finding_verifications
            SET status = 'pending', error = 'interrupted by an engine restart; requeued', updated_at = now()
            WHERE status = 'running' AND (started_at IS NULL OR started_at < %s)
            RETURNING id
            """,
            (started_before,),
        ).fetchall()
        return len(rows)

    def claim_job(self, conn, *, now: datetime) -> dict[str, Any] | None:
        """The next due job of an active run (oldest run first), marked running."""

        row = conn.execute(
            f"""
            SELECT {", ".join("v." + column.strip() for column in JOB_COLUMNS.split(","))}
            FROM workflows.assessment_finding_verifications v
            JOIN workflows.assessment_verification_runs r ON r.id = v.run_id
            WHERE v.status = 'pending' AND v.available_at <= %s AND r.status IN ('pending', 'running')
            ORDER BY v.run_id ASC, v.id ASC
            LIMIT 1
            FOR UPDATE OF v SKIP LOCKED
            """,
            (now,),
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            """
            UPDATE workflows.assessment_finding_verifications
            SET status = 'running', started_at = %s, error = NULL, updated_at = now()
            WHERE id = %s
            """,
            (now, row["id"]),
        )
        return {**row, "status": "running", "started_at": now}

    def update_job(self, conn, job_id: int, **fields: Any) -> None:
        if not fields:
            return
        unknown = set(fields) - JOB_UPDATE_FIELDS
        if unknown:
            raise ValueError(f"unknown verification columns: {sorted(unknown)}")
        parts = []
        values = []
        for key in sorted(fields):
            parts.append(f"{key} = %s")
            value = fields[key]
            values.append(Jsonb(value) if key in JSON_FIELDS and value is not None else value)
        conn.execute(
            f"UPDATE workflows.assessment_finding_verifications SET {', '.join(parts)}, updated_at = now() "
            "WHERE id = %s",
            (*values, job_id),
        )

    def delay_pending_jobs(self, conn, run_id: int, *, until: datetime, exclude_job_id: int) -> int:
        """Hold the other pending jobs of the run (same account requirement) until ``until``."""

        rows = conn.execute(
            """
            UPDATE workflows.assessment_finding_verifications
            SET available_at = %s, updated_at = now()
            WHERE run_id = %s AND status = 'pending' AND available_at < %s AND id <> %s
            RETURNING id
            """,
            (until, run_id, until, exclude_job_id),
        ).fetchall()
        return len(rows)

    def load_jobs(self, conn, run_id: int) -> list[dict[str, Any]]:
        return conn.execute(
            f"SELECT {JOB_COLUMNS} FROM workflows.assessment_finding_verifications WHERE run_id = %s ORDER BY id",
            (run_id,),
        ).fetchall()

    def load_assessment_jobs(self, conn, assessment_id: int) -> list[dict[str, Any]]:
        return conn.execute(
            f"""
            SELECT {JOB_COLUMNS} FROM workflows.assessment_finding_verifications
            WHERE assessment_id = %s ORDER BY id
            """,
            (assessment_id,),
        ).fetchall()

    def count_open_jobs(self, conn, run_id: int) -> int:
        row = conn.execute(
            """
            SELECT count(*) AS n FROM workflows.assessment_finding_verifications
            WHERE run_id = %s AND status IN ('pending', 'running')
            """,
            (run_id,),
        ).fetchone()
        return int(row["n"])

    def count_running_jobs(self, conn, run_id: int) -> int:
        row = conn.execute(
            "SELECT count(*) AS n FROM workflows.assessment_finding_verifications WHERE run_id = %s AND status = 'running'",
            (run_id,),
        ).fetchone()
        return int(row["n"])

    def load_finding(self, conn, assessment_id: int, finding_id: int) -> dict[str, Any] | None:
        """The finding a job verifies (read only)."""

        return conn.execute(
            f"SELECT {FINDING_COLUMNS} FROM workflows.assessment_findings WHERE id = %s AND assessment_id = %s",
            (finding_id, assessment_id),
        ).fetchone()

    # -- report -----------------------------------------------------------------

    def store_report_section(
        self, conn, assessment_id: int, section: dict[str, Any], *, only_if_missing: bool = False
    ) -> bool:
        """Set ``report.verifications``; every other report key is left as it is. No-op without a report.

        One atomic ``jsonb_set`` on the row as it is when the update runs (no read-modify-write of the
        report), so a newer report written meanwhile keeps all its other keys. A section is never
        replaced by one generated earlier (``generated_at``), and ``only_if_missing`` (the repair pass)
        writes only where the key is absent.
        """

        row = conn.execute(
            """
            UPDATE public.security_assessments
            SET report = jsonb_set(report, ARRAY[%(key)s]::text[], %(section)s::jsonb, true)
            WHERE id = %(id)s AND report IS NOT NULL AND jsonb_typeof(report) = 'object'
              AND (
                NOT (report ? %(key)s)
                OR (
                  NOT %(only_if_missing)s
                  AND COALESCE(report -> %(key)s ->> 'generated_at', '') <= COALESCE(%(generated_at)s, '')
                )
              )
            RETURNING id
            """,
            {
                "key": REPORT_KEY,
                "section": Jsonb(section),
                "id": assessment_id,
                "only_if_missing": only_if_missing,
                "generated_at": section.get("generated_at"),
            },
        ).fetchone()
        return row is not None

    def assessments_missing_report_section(self, conn, *, limit: int = 10) -> list[int]:
        """Assessments with verification runs whose stored report lacks the section (e.g. regenerated by a refresh)."""

        # Driven from the runs table (index on assessment_id): only assessments with a run are read.
        rows = conn.execute(
            """
            SELECT a.id
            FROM (SELECT DISTINCT r.assessment_id FROM workflows.assessment_verification_runs r) runs
            JOIN public.security_assessments a ON a.id = runs.assessment_id
            WHERE a.report IS NOT NULL AND jsonb_typeof(a.report) = 'object' AND NOT (a.report ? %s)
            ORDER BY a.id
            LIMIT %s
            """,
            (REPORT_KEY, limit),
        ).fetchall()
        return [int(row["id"]) for row in rows]

    # -- artifact retention -------------------------------------------------------

    def active_workspace_ids(
        self,
        conn,
        *,
        retain_finished_after: datetime,
        retain_inactive_after: datetime,
        job_offset: int,
        evidence_offset: int,
    ):
        """Workspaces that active (or recently stopped) runs and recent jobs still use, and the scans they read."""

        rows = conn.execute(
            """
            SELECT (%s::bigint + v.id)::bigint AS workspace_id
            FROM workflows.assessment_finding_verifications v
            WHERE v.status = 'running' OR v.updated_at >= %s
            UNION ALL
            SELECT (%s::bigint + r.id)::bigint AS workspace_id
            FROM workflows.assessment_verification_runs r
            WHERE r.status IN ('pending', 'running') OR (r.status = 'stopped' AND r.updated_at >= %s)
            """,
            (job_offset, retain_finished_after, evidence_offset, retain_inactive_after),
        ).fetchall()
        scans = conn.execute(
            """
            SELECT DISTINCT s.id, s.repo_kind, s.repo_full, s.commit_sha, s.dependencies, s.dependencies_detail
            FROM workflows.assessment_verification_runs r
            JOIN public.security_assessments a ON a.id = r.assessment_id
            JOIN public.scans s ON s.id = ANY(a.scan_ids)
            WHERE r.status IN ('pending', 'running') OR (r.status = 'stopped' AND r.updated_at >= %s)
            """,
            (retain_inactive_after,),
        ).fetchall()
        return {int(row["workspace_id"]) for row in rows}, list(scans)
