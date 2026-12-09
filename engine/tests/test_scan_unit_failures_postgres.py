"""Failure figures of a scan count units that never completed, not failed metadata rows.

Production case: an infrastructure failure (the access program was unavailable) failed two
units; each wrote an ``attempt 1`` failure row and a ``step failed after 1 attempt`` row, both
``status = 'failed'``. Both units completed when the scan was resumed. The scan's own
``reasoning.incomplete_units`` was empty, but every figure that counted failed rows said four
failures. A unit (job key: kind, step, input, repeat run, post-script, batch) with a completed
row is not a failure: it is counted as retried.

Checks the backend scan status summary (``GET /api/scans``, through ``e2e_backend_actions.mjs``),
the Operations figures of the engine (``operations_counts``) and the analysis gaps an assessment
reads (``load_member_analysis_gaps``) on real PostgreSQL.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest
from e2e_candidate_support import backend, requires_backend
from test_assessment_refresh_postgres import Database

from open_kritt_engine.assessments.db import PostgresAssessmentStore
from open_kritt_engine.concurrency_monitor import operations_counts

DATABASE_URL = os.getenv("OPENKRITT_TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="OPENKRITT_TEST_DATABASE_URL is not set")

STEP = 900001
INFRA = "access program unavailable: catalog request failed"


@pytest.fixture
def scan():
    db = Database(DATABASE_URL)
    with db.connect() as conn:
        scan_id = conn.execute(
            """
            INSERT INTO public.scans
                (workflow_id, post_script_id, repo_full, commit_sha, repo_scope, dependencies, configuration,
                 model, harness, status, scopes, reasoning)
            VALUES (1, 1, 'example/app', 'abc123', 'full', '{}', '{}', 'example/model', 'codex', 'running',
                    '{"files": [], "lines": []}', '{"incomplete_units": [], "analysis_complete": true}')
            RETURNING id
            """
        ).fetchone()["id"]
    yield db, scan_id
    with db.connect() as conn:
        conn.execute("DELETE FROM workflows.step_metadata WHERE scan_id = %s", (scan_id,))
        conn.execute("DELETE FROM public.scans WHERE id = %s", (scan_id,))


def insert_rows(db, scan_id, rows):
    start = datetime.now(timezone.utc) - timedelta(hours=1)
    with db.connect() as conn:
        for index, row in enumerate(rows):
            conn.execute(
                """
                INSERT INTO workflows.step_metadata
                    (scan_id, workflow_id, step_id, prev_id, prev_table, repeat_run, status, phase, error, kind,
                     post_script_id, batch_index, run_started_at, inserted_at, updated_at)
                VALUES (%s, 1, %s, %s, 'workflows.step_results', 1, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    scan_id,
                    row.get("step", STEP),
                    row.get("prev"),
                    row["status"],
                    row.get("phase", row["status"]),
                    row.get("error"),
                    row.get("kind", "step"),
                    row.get("post_script_id"),
                    row.get("batch"),
                    start + timedelta(minutes=index),
                    start + timedelta(minutes=index),
                    start + timedelta(minutes=index),
                ),
            )


def infra_failure(prev, **extra):
    """The two failure rows a unit writes when its only attempt fails."""

    return [
        {"prev": prev, "status": "failed", "phase": "failed", "error": f"attempt 1 failed: {INFRA}", **extra},
        {
            "prev": prev,
            "status": "failed",
            "phase": "failed",
            "error": f"step failed after 1 attempt: {INFRA}",
            **extra,
        },
    ]


def production_rows():
    return [
        *infra_failure(101),
        *infra_failure(102),
        {"prev": 101, "status": "completed"},
        {"prev": 102, "status": "completed"},
        {"prev": 103, "status": "completed"},
    ]


def test_superseded_failures_are_not_counted_as_failed_units(scan):
    db, scan_id = scan
    insert_rows(db, scan_id, production_rows())

    counts = operations_counts(db)["scan_jobs"][str(scan_id)]
    assert (counts["failed"], counts["retried"], counts["failed_attempts"]) == (0, 2, 4)
    assert counts["done"] == 3

    with db.connect() as conn:
        assert PostgresAssessmentStore(db).load_member_analysis_gaps(conn, scan_id) == []


@requires_backend
def test_backend_status_summary_counts_units_and_marks_retried_errors(scan):
    db, scan_id = scan
    insert_rows(
        db,
        scan_id,
        [
            *production_rows(),
            # A unit that failed and never completed: the one real failure.
            *infra_failure(104),
            # A post-processing batch that failed once and completed on its retry.
            {"kind": "post_script", "post_script_id": 1, "batch": 1, "status": "failed", "error": "attempt 1: x"},
            {"kind": "post_script", "post_script_id": 1, "batch": 1, "status": "completed"},
        ],
    )

    answer = backend("scan-status-summary", scan_id)
    assert answer["ok"], answer
    summary = answer["result"]

    assert summary["failedAttempts"] == 7  # the rows, as before
    assert (summary["failedUnits"], summary["stepFailedUnits"], summary["postFailedUnits"]) == (1, 1, 0)
    assert (summary["retriedUnits"], summary["stepRetriedUnits"], summary["postRetriedUnits"]) == (3, 2, 1)
    # Only the attempts of the unit that is still failed count as current failures.
    assert summary["currentFailedAttempts"] == 2
    assert summary["latestError"]["message"].endswith(INFRA)
    assert summary["latestError"]["superseded"] is False
    superseded = [error for error in summary["recentErrors"] if error.get("superseded")]
    assert superseded and all(error["kind"] in ("step", "post_script") for error in superseded)
    # Errors of the failed unit are listed before the retried ones.
    first_superseded = next(index for index, error in enumerate(summary["recentErrors"]) if error.get("superseded"))
    assert all(not error.get("superseded") for error in summary["recentErrors"][:first_superseded])

    counts = operations_counts(db)["scan_jobs"][str(scan_id)]
    assert (counts["failed"], counts["retried"], counts["failed_attempts"]) == (1, 3, 7)


@requires_backend
def test_backend_status_summary_of_the_production_case_has_no_failure(scan):
    db, scan_id = scan
    insert_rows(db, scan_id, production_rows())

    answer = backend("scan-status-summary", scan_id)
    assert answer["ok"], answer
    summary = answer["result"]

    assert summary["failedAttempts"] == 4
    assert (summary["failedUnits"], summary["retriedUnits"], summary["currentFailedAttempts"]) == (0, 2, 0)
    assert summary["latestError"] is None
    assert all(error["superseded"] for error in summary["recentErrors"] if error.get("metadataId"))


@requires_backend
def test_a_unit_with_any_cyber_safety_block_is_never_retried(scan):
    """A unit given up as failed whose earlier attempt the provider blocked is a refusal: not retried."""

    db, scan_id = scan
    insert_rows(
        db,
        scan_id,
        [
            {"prev": 201, "status": "failed", "phase": "failed", "error": "attempt 1: cyber_safety_blocked"},
            {"prev": 201, "status": "failed", "phase": "unit_failed", "error": "step failed after 2 attempts: x"},
            {"prev": 202, "status": "failed", "phase": "unit_refused", "error": "cyber_safety_blocked"},
            {"prev": 203, "status": "failed", "phase": "unit_failed", "error": "step failed after 3 attempts: y"},
        ],
    )
    with db.connect() as conn:
        conn.execute("UPDATE public.scans SET status = 'completed' WHERE id = %s", (scan_id,))

    preview = backend("unit-retry-preview", scan_id)["result"]
    assert (preview["retryable"], preview["refused"]) == (1, 2)
    assert [unit["prevId"] for unit in preview["retryableUnits"]] == ["203"]

    accepted = backend("retry-failed-units", scan_id)
    assert accepted["ok"] and accepted["result"]["kind"] == "ok", accepted
    assert accepted["result"]["retry"]["superseded_rows"] == 1
    with db.connect() as conn:
        phases = {
            (row["prev_id"], row["phase"])
            for row in conn.execute(
                "SELECT prev_id, phase FROM workflows.step_metadata WHERE scan_id = %s", (scan_id,)
            ).fetchall()
        }
        status = conn.execute("SELECT status FROM public.scans WHERE id = %s", (scan_id,)).fetchone()["status"]
    assert phases == {(201, "failed"), (201, "unit_failed"), (202, "unit_refused"), (203, "superseded")}
    assert status == "pending"
    with db.connect() as conn:
        from open_kritt_engine.db import Database as EngineDatabase

        abandoned = EngineDatabase(DATABASE_URL).load_abandoned_unit_keys(conn, scan_id)
    assert {key[1] for key in abandoned} == {201, 202}


def insert_bulk(db, scan_id, *, units, failed_units, retried_units):
    """``units`` completed units of one step, plus failure rows: two per unit, like a failed attempt."""

    with db.connect() as conn:
        conn.execute(
            """
            INSERT INTO workflows.step_metadata
                (scan_id, workflow_id, step_id, prev_id, prev_table, repeat_run, status, phase, error, kind,
                 run_started_at, inserted_at, updated_at)
            SELECT %s, 1, %s, n, 'workflows.step_results', 1, 'completed', 'completed', NULL, 'step',
                   now() - interval '1 hour', now() - interval '1 hour', now() - interval '1 hour'
            FROM generate_series(1, %s) AS n
            """,
            (scan_id, STEP, units),
        )
        # Failures of units that never completed (prev ids above ``units``) and of units that did.
        conn.execute(
            """
            INSERT INTO workflows.step_metadata
                (scan_id, workflow_id, step_id, prev_id, prev_table, repeat_run, status, phase, error, kind,
                 run_started_at, inserted_at, updated_at)
            SELECT %s, 1, %s, n, 'workflows.step_results', 1, 'failed', 'failed', 'attempt failed', 'step',
                   now() - interval '1 hour', now() - interval '1 hour', now() - interval '1 hour'
            FROM (SELECT generate_series(%s + 1, %s + %s) AS n UNION ALL SELECT generate_series(1, %s)) AS ids,
                 generate_series(1, 2)
            """,
            (scan_id, STEP, units, units, failed_units, retried_units),
        )


@requires_backend
def test_unit_figures_of_a_large_scan_are_computed_in_one_pass(scan):
    """A scan of tens of thousands of rows (thousands failed) is counted in one grouped pass.

    The figures were computed with a correlated lookup per failed row that the lineage index could
    not serve (about 30 s on a 53k-row scan, on every monitor tick). The bound below is generous;
    the grouped queries take well under a second here.
    """

    import time

    db, scan_id = scan
    insert_bulk(db, scan_id, units=30000, failed_units=1500, retried_units=2500)

    started = time.monotonic()
    counts = operations_counts(db)["scan_jobs"][str(scan_id)]
    monitor_seconds = time.monotonic() - started
    assert (counts["failed"], counts["retried"], counts["failed_attempts"]) == (1500, 2500, 8000)
    assert counts["done"] == 30000

    started = time.monotonic()
    answer = backend("scan-status-summary", scan_id)
    backend_seconds = time.monotonic() - started
    summary = answer["result"]
    assert (summary["failedUnits"], summary["retriedUnits"]) == (1500, 2500), summary
    assert monitor_seconds < 5, monitor_seconds
    assert backend_seconds < 20, backend_seconds
