"""PostgreSQL integration tests for ``PostgresAssessmentStore``.

Skipped unless ``OPENKRITT_TEST_DATABASE_URL`` points at a database with the
``database/init`` migrations applied. Every test runs in one transaction that
is rolled back, so the database is left unchanged.
"""

import os
from datetime import datetime, timedelta, timezone

import pytest

from open_kritt_engine.assessments.db import PostgresAssessmentStore

DATABASE_URL = os.getenv("OPENKRITT_TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="OPENKRITT_TEST_DATABASE_URL is not set")


@pytest.fixture
def conn():
    psycopg = pytest.importorskip("psycopg")
    from psycopg.rows import dict_row

    connection = psycopg.connect(DATABASE_URL, row_factory=dict_row)
    try:
        yield connection
    finally:
        connection.rollback()
        connection.close()


@pytest.fixture
def store():
    return PostgresAssessmentStore(database=None)


def create_assessment(conn, **fields):
    values = {"name": "test assessment", "repo_full": "example/app", "commit_sha": "abc123", "scan_ids": [], **fields}
    row = conn.execute(
        """
        INSERT INTO public.security_assessments (name, repo_full, commit_sha, scan_ids, status)
        VALUES (%(name)s, %(repo_full)s, %(commit_sha)s, %(scan_ids)s, %(status)s)
        RETURNING id
        """,
        {"status": "pending", **values},
    ).fetchone()
    return int(row["id"])


def create_scan(conn, commit_sha: str) -> int:
    row = conn.execute(
        """
        INSERT INTO public.scans
            (workflow_id, post_script_id, repo_full, commit_sha, repo_scope, dependencies, configuration, model,
             harness, status, scopes)
        VALUES (1, 1, 'example/app', %(commit_sha)s, 'full', '{}', '{}', 'example/model', 'codex', 'completed',
                '{"files": [], "lines": []}')
        RETURNING id
        """,
        {"commit_sha": commit_sha},
    ).fetchone()
    return int(row["id"])


def test_assessment_lifecycle(conn, store):
    assessment_id = create_assessment(conn)
    assert assessment_id in store.next_assessment_ids(conn, exclude=set(), limit=1000)
    assert assessment_id not in store.next_assessment_ids(conn, exclude={assessment_id}, limit=1000)
    assert store.lock_assessment(conn, assessment_id)["status"] == "pending"
    store.mark_running(conn, assessment_id)
    store.set_stage(conn, assessment_id, "validation")
    row = store.load_assessment(conn, assessment_id)
    assert (row["status"], row["stage"]) == ("running", "validation")
    assert row["started_at"] is not None
    store.store_report(conn, assessment_id, {"report_version": 1}, "# report")
    store.complete_assessment(conn, assessment_id)
    assert store.load_assessment(conn, assessment_id)["status"] == "completed"
    store.fail_assessment(conn, assessment_id, "late failure")
    assert store.load_assessment(conn, assessment_id)["status"] == "completed", "finished assessments stay finished"


def test_jobs_are_unique_claimed_serially_and_requeued(conn, store):
    assessment_id = create_assessment(conn)
    specs = [{"target_key": "batch-0001", "target": {"n": 1}}, {"target_key": "batch-0002"}]
    store.insert_jobs(
        conn, assessment_id, "ranking", [{"target_key": "__plan__", "kind": "plan", "status": "completed"}]
    )
    store.insert_jobs(conn, assessment_id, "ranking", specs)
    store.insert_jobs(conn, assessment_id, "ranking", specs)
    assert store.plan_exists(conn, assessment_id, "ranking")
    assert store.count_open_jobs(conn, assessment_id, "ranking") == 2
    assert store.count_model_jobs(conn, assessment_id) == 2
    now = datetime.now(timezone.utc)
    first = store.claim_job(conn, assessment_id, "ranking", now=now, serial=True)
    assert first["target_key"] == "batch-0001"
    assert first["target"] == {"n": 1}
    assert store.claim_job(conn, assessment_id, "ranking", now=now, serial=True) is None
    second = store.claim_job(conn, assessment_id, "ranking", now=now, serial=False)
    assert second["target_key"] == "batch-0002"
    assert store.requeue_orphaned_jobs(conn, assessment_id, started_before=now + timedelta(seconds=1)) == 2
    store.update_job(conn, first["id"], status="failed", error="x", output_json={"a": 1}, attempts=3)
    assert store.reset_failed_jobs(conn, assessment_id, "ranking") == 1
    jobs = {job["target_key"]: job for job in store.load_jobs(conn, assessment_id, "ranking")}
    assert jobs["batch-0001"]["status"] == "pending"
    assert jobs["batch-0001"]["output_json"] == {"a": 1}
    with pytest.raises(ValueError):
        store.update_job(conn, first["id"], assessment_id=999)


def test_account_rate_limit_holds_pending_model_jobs_without_counting(conn, store):
    assessment_id = create_assessment(conn)
    store.insert_jobs(
        conn,
        assessment_id,
        "validation",
        [{"target_key": "a"}, {"target_key": "b"}, {"target_key": "c", "kind": "deterministic"}],
    )
    jobs = {job["target_key"]: job for job in store.load_jobs(conn, assessment_id, "validation")}
    until = datetime.now(timezone.utc) + timedelta(minutes=30)
    held = store.delay_pending_model_jobs(conn, assessment_id, until=until, exclude_job_id=int(jobs["a"]["id"]))
    assert held == 1
    jobs = {job["target_key"]: job for job in store.load_jobs(conn, assessment_id, "validation")}
    assert jobs["b"]["available_at"] == until
    assert jobs["b"]["rate_limit_deferrals"] == 0
    assert jobs["a"]["available_at"] < until
    assert jobs["c"]["available_at"] < until
    assert store.delay_pending_model_jobs(conn, assessment_id, until=until) == 1


def test_findings_round_trip_and_updates_are_whitelisted(conn, store):
    assessment_id = create_assessment(conn)
    ids = store.insert_findings(
        conn,
        assessment_id,
        [
            {
                "source_kind": "scan_finding",
                "finding": {"title": "x", "trigger_flow": ["a", "b"]},
                "fingerprint": "f1",
                "cwe": "CWE-89",
                "cwe_status": "known",
                "asvs_requirements": ["V1.2.4"],
                "finding_class": "vulnerability",
            }
        ],
    )
    store.update_finding(
        conn, ids[0], validation_verdict="confirmed", validation={"verdict": "confirmed"}, rank=1, is_canonical=True
    )
    [finding] = store.load_findings(conn, assessment_id)
    assert finding["finding"]["trigger_flow"] == ["a", "b"]
    assert finding["validation"] == {"verdict": "confirmed"}
    assert finding["asvs_requirements"] == ["V1.2.4"]
    with pytest.raises(ValueError):
        store.update_finding(conn, ids[0], source_kind="tool_finding")
    store.delete_findings(conn, assessment_id, source_kind="scan_finding")
    assert store.load_findings(conn, assessment_id) == []


def test_requirements_replace_and_load(conn, store):
    assessment_id = create_assessment(conn)
    row = {
        "requirement_id": "V1.2.4",
        "section_id": "V1.2",
        "chapter_id": "V1",
        "level": 1,
        "status": "not_tested",
        "reason": "needs_human",
        "verification_method": "human",
        "needs_runtime": False,
        "needs_human": True,
        "needs_human_sources": ["verification_method"],
        "evidence": [],
        "finding_ids": [3],
        "rationale": "r",
        "decided_by": "deterministic",
        "model_status": "pass",
    }
    store.replace_requirements(conn, assessment_id, [row])
    store.replace_requirements(conn, assessment_id, [row])
    [loaded] = store.load_requirements(conn, assessment_id)
    assert loaded["needs_human_sources"] == ["verification_method"]
    assert loaded["model_status"] == "pass"
    assert loaded["finding_ids"] == [3]


def test_default_ranker_prefers_neutral_mode(conn, store):
    conn.execute("INSERT INTO public.severity_rankers (name, content, mode) VALUES ('Zeta', 'z', 'neutral')")
    ranker = store.load_severity_ranker(conn, None)
    assert ranker is not None
    explicit = store.load_severity_ranker(conn, int(ranker["id"]))
    assert explicit["id"] == ranker["id"]
    assert store.load_severity_ranker(conn, -1) is None


def test_artifact_retention_keeps_active_and_recently_stopped_assessments(conn, store):
    kept_scan = create_scan(conn, "c" * 40)
    dropped_scan = create_scan(conn, "d" * 40)
    active = create_assessment(conn, status="running", scan_ids=[kept_scan])
    stopped = create_assessment(conn, status="stopped")
    finished = create_assessment(conn, status="completed", scan_ids=[dropped_scan])
    store.insert_jobs(conn, active, "validation", [{"target_key": "finding-1"}])
    job = store.claim_job(conn, active, "validation", now=datetime.now(timezone.utc), serial=False)
    now = datetime.now(timezone.utc)
    workspace_ids, scans = store.artifact_retention(
        conn,
        retain_finished_after=now + timedelta(hours=1),
        retain_inactive_after=now - timedelta(hours=1),
        job_offset=1_000,
        evidence_offset=500_000,
    )
    assert 1_000 + int(job["id"]) in workspace_ids
    assert 500_000 + active in workspace_ids
    assert 500_000 + stopped in workspace_ids
    assert 500_000 + finished not in workspace_ids
    # Other assessments in the database may add their own scans; only these two are checked.
    retained_scan_ids = {int(scan["id"]) for scan in scans}
    assert kept_scan in retained_scan_ids
    assert dropped_scan not in retained_scan_ids


def test_member_analysis_gaps_list_steps_that_never_completed(conn, store):
    scan_id = create_scan(conn, "e" * 40)
    step_id = int(
        conn.execute(
            """
            INSERT INTO public.steps (content, output_format, name, depth, multi_output, is_last_step)
            VALUES ('prompt', '{}', 'Analyse unit', 1, false, true) RETURNING id
            """
        ).fetchone()["id"]
    )
    rows = [
        (10, "failed", "step failed after 2 attempts: attempt 1: boom | attempt 2: blocked", "step"),
        (10, "failed", "attempt 1: boom", "step"),
        (10, "failed", "attempt 2: blocked. Diagnostic: cyber_safety_blocked.", "step"),
        (11, "failed", "attempt 1: boom", "step"),
        (11, "completed", None, "step"),
        (12, "failed", "post-processing failed", "post_script"),
    ]
    for prev_id, status, error, kind in rows:
        conn.execute(
            """
            INSERT INTO workflows.step_metadata (scan_id, step_id, prev_id, prev_table, status, error, kind)
            VALUES (%s, %s, %s, 'workflows.step_results', %s, %s, %s)
            """,
            (scan_id, step_id, prev_id, status, error, kind),
        )
    gaps = store.load_member_analysis_gaps(conn, scan_id)
    assert [(row["prev_id"], row["attempts"], row["refused"]) for row in gaps] == [(10, 2, True)]
    assert gaps[0]["error"].startswith("step failed after 2 attempts")
    assert gaps[0]["step_name"] == "Analyse unit" and gaps[0]["input_answer"] is None
    assert store.load_workflow_names(conn, [-1]) == {}


def test_waiting_assessments_are_promoted_only_when_their_scans_finish(conn, store):
    def scan(status):
        scan_id = create_scan(conn, "a" * 40)
        conn.execute("UPDATE public.scans SET status = %s WHERE id = %s", (status, scan_id))
        return scan_id

    done, running, failed = scan("completed"), scan("running"), scan("failed")
    ready = create_assessment(conn, scan_ids=[done], status="waiting_for_scans")
    waiting = create_assessment(conn, scan_ids=[done, running], status="waiting_for_scans")
    broken = create_assessment(conn, scan_ids=[done, failed], status="waiting_for_scans")
    gone = create_assessment(conn, scan_ids=[done, 987654321], status="waiting_for_scans")
    untouched = create_assessment(conn, scan_ids=[failed], status="stopped")
    promoted = {row["id"]: row["status"] for row in store.promote_waiting_assessments(conn)}
    assert promoted == {ready: "pending", broken: "needs_decision", gone: "needs_decision"}
    assert store.load_assessment(conn, waiting)["status"] == "waiting_for_scans"
    assert store.load_assessment(conn, untouched)["status"] == "stopped"
    assert f"#{failed}" in store.load_assessment(conn, broken)["error"]
    assert ready in store.next_assessment_ids(conn, exclude=set(), limit=1000)
    assert waiting not in store.next_assessment_ids(conn, exclude=set(), limit=1000)
    assert store.promote_waiting_assessments(conn) == []


def test_plan_rows_job_targets_and_ranked_count(conn, store):
    assessment_id = create_assessment(conn)
    other = create_assessment(conn)
    finding = {"source_kind": "scan_finding", "finding": {"title": "x"}}
    ids = store.insert_findings(conn, assessment_id, [finding, finding, finding])
    store.insert_findings(conn, other, [finding])
    store.update_finding(conn, ids[0], rank=1)
    store.update_finding(conn, ids[2], rank=2)
    assert store.count_ranked_findings(conn, assessment_id) == 2
    assert store.count_ranked_findings(conn, other) == 0
    for stage in ("validation", "ranking"):
        store.insert_jobs(
            conn,
            assessment_id,
            stage,
            [
                {"target_key": "__plan__", "kind": "plan", "status": "completed", "output_json": {"stage": stage}},
                {"target_key": "batch-0001", "target": {"batch": 1}},
            ],
        )
    plans = store.load_plan_rows(conn, assessment_id)
    assert [(row["stage"], row["output_json"]) for row in plans] == [
        ("validation", {"stage": "validation"}),
        ("ranking", {"stage": "ranking"}),
    ]
    assert store.load_plan_rows(conn, other) == []
    job = store.load_jobs(conn, assessment_id, "ranking")[1]
    store.update_job(conn, job["id"], target={"batch": 1, "finding_ids": [ids[1]]}, output_json={"big": "x" * 100})
    targets = store.load_job_targets(conn, assessment_id, "ranking")
    assert [row["kind"] for row in targets] == ["plan", "model"]
    assert targets[0]["plan_output"] == {"stage": "ranking"}
    assert targets[1]["plan_output"] is None and "output_json" not in targets[1]
    assert targets[1]["target"] == {"batch": 1, "finding_ids": [ids[1]]}
