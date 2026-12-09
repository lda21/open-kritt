"""Continuing a scan that completed at its job limit (backend action ``POST /api/scans/:id/continue``).

The action raises the scan's job limit and returns it to ``pending`` with
``reasoning = {"continuations": [...]}``. The worker then derives the pending jobs again
from the stored results: completed units and units given up after their retries (or
refused by the provider) are never started again; only the units the limit left
unstarted run, then post-processing handles the findings that are still undecided.
"""

from __future__ import annotations

from datetime import datetime, timezone

from test_unit_outcomes import DATABASE_URL, QueueDb, base_scan, pg, queue_worker  # noqa: F401

from open_kritt_engine.unit_outcomes import analysis_record


def test_continued_scan_runs_only_the_units_the_limit_left_unstarted(monkeypatch):
    # Step 1 is done; unit 11 of step 2 was given up after its retries; unit 12 never started.
    db = QueueDb(scan=base_scan(job_limit=3, jobs_started=2, reasoning={"continuations": [{"previous_limit": 2}]}))
    db.completed = {(1, 0, None, 1)}
    started = []

    def execute_job(*, job, **_kwargs):
        started.append((job.step.id, job.state.prev_id))
        db.completed = {*db.completed, (job.step.id, job.state.prev_id, job.state.prev_table, job.state.repeat_run)}
        return True

    worker = queue_worker(monkeypatch, db, execute_job=execute_job)
    worker.process_scan(db.scan)
    worker.process_scan(db.scan)

    assert started == [(2, 12)]
    assert ("running", "post_processing") in db.transitions
    assert [unit["unit_id"] for unit in db.recorded["incomplete_units"]] == ["u-11"]


def test_not_started_units_name_their_step_for_the_continuation_estimate(monkeypatch):
    db = QueueDb(scan=base_scan(job_limit=2, jobs_started=2, configuration={"job_limit_action": "complete"}))
    db.completed = {(1, 0, None, 1)}
    worker = queue_worker(monkeypatch, db, execute_job=lambda **_kwargs: False)
    worker.process_scan(db.scan)
    not_started = [unit for unit in db.finished["record"]["incomplete_units"] if unit["status"] == "not_started"]
    assert [(unit["step_id"], unit["depth"], unit["step_name"]) for unit in not_started] == [(2, 1, "s")]


def test_postgres_continuation_keeps_history_and_admits_only_new_slots(pg):  # noqa: F811
    from open_kritt_engine.db import Database

    db = Database("")
    scan_id = pg.execute(
        """
        INSERT INTO public.scans
            (workflow_id, post_script_id, repo_full, commit_sha, repo_scope, dependencies, configuration, model,
             harness, status, scopes, job_limit, jobs_started, reasoning)
        VALUES (1, 1, 'example/app', 'abc', 'full', '{}', '{"job_limit_action": "complete"}', 'm', 'codex',
                'running', '{"files": [], "lines": []}', 2, 2,
                '{"continuations": [{"previous_limit": 1, "new_limit": 2}], "unit_retries": [{"retried_units": 1}]}')
        RETURNING id
        """
    ).fetchone()["id"]

    def claim(prev_id):
        return db.claim_step_metadata(
            pg,
            scan_id=scan_id,
            workflow_id=1,
            step_id=5,
            prev_id=prev_id,
            prev_table="workflows.step_results",
            repeat_run=1,
            prompt_template="t",
            prompt_filled="",
            checked_out_commit=None,
            run_started_at=datetime.now(timezone.utc),
        )

    # At the limit no new unit starts, and finishing at the limit keeps the continuation history.
    assert claim(1) is None
    entry = {"unit_id": "s#1", "status": "not_started", "step_id": 5, "depth": 1}
    assert db.finish_scan_at_job_limit(pg, scan_id, continue_to_post_processing=True, record=analysis_record([entry]))
    reasoning = pg.execute("SELECT reasoning FROM public.scans WHERE id = %s", (scan_id,)).fetchone()["reasoning"]
    assert reasoning["code"] == "job_limit_reached"
    assert reasoning["continuations"] == [{"previous_limit": 1, "new_limit": 2}]
    assert reasoning["unit_retries"] == [{"retried_units": 1}]
    assert reasoning["incomplete_units"][0]["step_id"] == 5

    # The continue action: limit raised, status pending; the engine admits the scan as running.
    pg.execute(
        """
        UPDATE public.scans SET job_limit = 3, status = 'running',
            reasoning = '{"continuations": [{"previous_limit": 2, "new_limit": 3}]}'
        WHERE id = %s
        """,
        (scan_id,),
    )
    metadata_id = claim(1)
    assert metadata_id is not None
    assert pg.execute("SELECT jobs_started FROM public.scans WHERE id = %s", (scan_id,)).fetchone()["jobs_started"] == 3
    # A unit that is running or completed is never claimed again; the limit is used up again.
    assert claim(1) is None
    assert claim(2) is None


def test_postgres_error_and_job_limit_stop_keep_both_operator_histories(pg):  # noqa: F811
    from open_kritt_engine.db import Database

    db = Database("")
    history = '{"continuations": [{"new_limit": 2}], "unit_retries": [{"retried_units": 4}], "code": "x"}'
    scan_id = pg.execute(
        """
        INSERT INTO public.scans
            (workflow_id, post_script_id, repo_full, commit_sha, repo_scope, dependencies, configuration, model,
             harness, status, scopes, job_limit, jobs_started, reasoning)
        VALUES (1, 1, 'example/app', 'abc', 'full', '{}', '{}', 'm', 'codex',
                'running', '{"files": [], "lines": []}', 1, 1, %s)
        RETURNING id
        """,
        (history,),
    ).fetchone()["id"]

    def reasoning():
        return pg.execute("SELECT reasoning FROM public.scans WHERE id = %s", (scan_id,)).fetchone()["reasoning"]

    assert db.set_scan_status_if_active(pg, scan_id, "failed", error="boom")
    assert reasoning() == {"continuations": [{"new_limit": 2}], "unit_retries": [{"retried_units": 4}], "error": "boom"}

    # The job-limit stop of a scan with nothing running keeps both histories as well.
    pg.execute("UPDATE public.scans SET status = 'running', reasoning = %s WHERE id = %s", (history, scan_id))
    scan = {"job_limit": 1, "jobs_started": 1}
    stopped = not db.claim_logical_job_slot(pg, scan=scan, scan_id=scan_id, already_started=False)
    assert stopped
    kept = reasoning()
    assert kept["code"] == "job_limit_reached"
    assert kept["continuations"] == [{"new_limit": 2}] and kept["unit_retries"] == [{"retried_units": 4}]
