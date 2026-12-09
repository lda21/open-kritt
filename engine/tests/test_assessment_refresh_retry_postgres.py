"""A retry during a refresh round runs only that round's failed jobs (PostgreSQL).

An assessment that failed during a refresh round is resumed by the operator (failed -> pending).
A failed job of the original run, at the same stage, must not run again inside the round: it would
re-validate a finding the round does not target, the round's integrity check would report a changed
verdict, and the round would fail at its report on every retry. The backend re-queues only the
round's failed jobs, and the engine claims only them while the round is active.
"""

from __future__ import annotations

from e2e_candidate_support import backend
from test_assessment_plan_extension_postgres import execute, jobs, run_workers
from test_assessment_refresh_postgres import database as database  # noqa: F401
from test_assessment_refresh_postgres import repo as repo  # noqa: F401
from test_assessment_refresh_postgres import runtime as runtime  # noqa: F401
from test_assessment_refresh_round2_postgres import (
    WORKERS,
    add_round_2,
    completed,
    production_state,
    stored_report,
)


def _fail_an_original_validation_job(db, state):
    """An original-run validation job that failed (not cyber-blocked): its targets stayed unvalidated."""

    original = [
        job
        for job in jobs(db, state.id, "validation")
        if job["status"] == "completed" and "refresh" not in (job["target"] or {})
    ]
    victim = original[-1]
    target = victim["target"] or {}
    ids = [int(value) for value in (target.get("finding_ids") or [target.get("finding_id")])]
    execute(
        db,
        "UPDATE workflows.assessment_jobs SET status = 'failed', error = 'validation job failed: boom' WHERE id = %s",
        (victim["id"],),
    )
    execute(
        db,
        "UPDATE workflows.assessment_findings SET validation_verdict = NULL, "
        'validation = \'{"status": "failed", "error": "boom"}\'::jsonb WHERE id = ANY(%s)',
        (ids,),
    )
    return victim, ids


def _fail_during_round_validation(db, state):
    fired = set()
    start = len(state.harness.of("validation"))

    def gate(stage, count):
        if stage == "validation" and count == start + 1 and "fail" not in fired:
            fired.add("fail")
            execute(
                db,
                "UPDATE public.security_assessments SET status = 'failed', error = 'provider outage' WHERE id = %s",
                (state.id,),
            )

    state.harness.gate = gate
    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)
    assert row["status"] == "failed" and row["stage"] == "validation", (row["status"], row["stage"])
    state.harness.gate = None


def _assert_round_completed_untouched(db, state, victim, ids):
    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)
    assert row["status"] == "completed", (row["status"], row["stage"], row["error"])
    by_id = {job["id"]: job for job in jobs(db, state.id, "validation")}
    assert by_id[victim["id"]]["status"] == "failed", "the original run's failed job did not run in the round"
    with db.connect() as conn:
        verdicts = conn.execute(
            "SELECT id, validation_verdict FROM workflows.assessment_findings WHERE id = ANY(%s)", (ids,)
        ).fetchall()
    assert all(item["validation_verdict"] is None for item in verdicts)
    integrity = row["configuration"]["refreshes"][-1]["integrity"]
    assert integrity["passed"] is True and integrity["violations"] == 0, integrity
    assert integrity.get("changed_verdict", 0) == 0, integrity


def test_resume_through_the_api_requeues_only_the_round_jobs(database, repo, tmp_path):  # noqa: F811
    db, created = database
    state = production_state(db, created, repo, tmp_path)
    victim, ids = _fail_an_original_validation_job(db, state)
    add_round_2(db, state)
    _fail_during_round_validation(db, state)

    answer = backend("resume-assessment", state.id)
    assert answer["ok"] and answer["result"]["kind"] == "ok", answer
    by_id = {job["id"]: job for job in jobs(db, state.id, "validation")}
    assert by_id[victim["id"]]["status"] == "failed", "the backend left the original run's failed job alone"
    requeued = [job for job in by_id.values() if job["status"] == "pending"]
    assert requeued and all((job["target"] or {}).get("refresh") == 2 for job in requeued)

    _assert_round_completed_untouched(db, state, victim, ids)


def test_engine_does_not_claim_an_earlier_run_job_inside_a_round(database, repo, tmp_path):  # noqa: F811
    """Defence in depth: an original-run job already re-queued (by an older backend) is not claimed."""

    db, created = database
    state = production_state(db, created, repo, tmp_path)
    victim, ids = _fail_an_original_validation_job(db, state)
    add_round_2(db, state)
    _fail_during_round_validation(db, state)

    # The unscoped re-queue of the backend before the fix.
    execute(
        db,
        "UPDATE workflows.assessment_jobs SET status = 'pending', available_at = now(), error = NULL "
        "WHERE assessment_id = %s AND stage = 'validation' AND status = 'failed' AND kind <> 'plan'",
        (state.id,),
    )
    execute(
        db,
        "UPDATE public.security_assessments SET status = 'pending', error = NULL WHERE id = %s",
        (state.id,),
    )
    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)
    assert row["status"] == "completed", (row["status"], row["stage"], row["error"])
    by_id = {job["id"]: job for job in jobs(db, state.id, "validation")}
    assert by_id[victim["id"]]["status"] == "pending", "the original run's job was not claimed inside the round"
    integrity = row["configuration"]["refreshes"][-1]["integrity"]
    assert integrity["passed"] is True and integrity["violations"] == 0, integrity


def test_an_acknowledged_integrity_failure_lets_the_round_complete(database, repo, tmp_path):  # noqa: F811
    """Recovery: the operator acknowledges the reported losses with a reason; the round completes."""

    db, created = database
    state = production_state(db, created, repo, tmp_path, remove_rerank=False)
    state.processor.legacy = True
    state.processor.legacy_with_check = True
    add_round_2(db, state)
    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)
    assert (row["status"], row["stage"]) == ("failed", "report")
    assert "refresh-integrity/acknowledge" in row["error"] and "restore" in row["error"]
    violations = row["configuration"]["refreshes"][1]["integrity"]["violations"]

    refused = backend("acknowledge-integrity", state.id, "too short", "ops-lead")
    assert refused["ok"] is False
    reason = "Ranks lost by the earlier engine; accepted after review, re-rank planned."
    answer = backend("acknowledge-integrity", state.id, reason, "ops-lead")
    assert answer["ok"] and answer["result"] == {"kind": "ok", "error": None, "round": 2}, answer

    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)
    assert row["status"] == "completed", (row["status"], row["stage"], row["error"])
    rounds = row["configuration"]["refreshes"]
    assert [item["state"] for item in rounds] == ["completed", "completed"]
    integrity = rounds[1]["integrity"]
    assert integrity["passed"] is False and integrity["override_applied"] is True
    assert integrity["overridden"]["by"] == "ops-lead"
    assert integrity["overridden"]["reason"] == reason
    assert integrity["overridden"]["counts"]["violations"] == violations
    assert "Integrity failure acknowledged by ops-lead" in stored_report(db, state.id)["report_markdown"]

    # A second acknowledgement is refused: the round is no longer failed.
    again = backend("acknowledge-integrity", state.id, reason, "ops-lead")
    assert again["ok"] and again["result"]["kind"] == "conflict"
