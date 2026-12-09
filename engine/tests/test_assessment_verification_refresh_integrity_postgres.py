"""Verification runs next to the refresh integrity guard and round-scoped claims (PostgreSQL).

The cross-model verification work (second opinions in their own tables, ``report.verifications``)
and the assessment stabilization work (a refresh round's integrity guard, job claims and counts
scoped to the active refresh round) touch the same assessment. These tests check they compose:

* a refresh on an assessment that has verification rows passes its integrity check, and the
  report the round writes keeps ``report.verifications`` (and records the completed status);
* the integrity snapshot and check read the findings only, never the verification tables: second
  opinions that disagree on every verdict and level never count as a violation;
* verification jobs are claimed whatever the assessment's refresh round is (they live in their own
  tables), and pending verification jobs neither block nor get claimed by the round-scoped
  assessment claim.

Skipped unless ``OPENKRITT_TEST_DATABASE_URL`` points at a database with the ``database/init``
migrations applied. Every row the tests create is deleted afterwards.
"""

from __future__ import annotations

from datetime import datetime, timezone

from test_assessment_verification_postgres import (
    DATABASE_URL,  # noqa: F401 - the module skip marker below reads it
    VerifyHarness,
    create_run,
    make_verifier,
    report,
    run_row,
    run_verifier,
    seed_completed,
    verification_rows,
)
from test_assessment_verification_postgres import database as database  # noqa: F401
from test_assessment_verification_postgres import pytestmark as pytestmark  # noqa: F401
from test_assessment_verification_postgres import repo as repo  # noqa: F401
from test_assessment_verification_postgres import runtime as runtime  # noqa: F401

from open_kritt_engine.assessments.db import PostgresAssessmentStore
from open_kritt_engine.assessments.integrity import SNAPSHOT_KEY, check_integrity, take_snapshot
from open_kritt_engine.assessments.verification_store import PostgresVerificationStore

EVERY_FINDING = {
    "impact_levels": ["critical", "high", "medium", "low", "informational", "unrated"],
    "verdicts": ["confirmed", "false_positive", "needs_runtime", "needs_human", "inconclusive"],
}


class DisagreeingHarness(VerifyHarness):
    """Every second opinion is a false positive rated informational (whatever the finding)."""

    def run(self, **arguments):
        from assessment_fakes import FakeResult
        from test_assessment_processor import validation_payload

        with self.lock:
            self.calls.append({"title": None})
        payload = {
            **validation_payload("false_positive"),
            "assessed_impact_level": "informational",
            "level_rationale": "Rated lower by the second model.",
        }
        return FakeResult(payload=payload, usage={"input": 1})


def _completed_assessment(db, created, repo, tmp_path):
    from test_assessment_plan_extension_postgres import make_processor
    from test_assessment_plan_extension_postgres import run_workers as run_assessment_workers
    from test_assessment_refresh_postgres import Harness, seed

    assessment_id, scan_id = seed(db, created)
    processor = make_processor(db, repo, tmp_path)
    processor.halt_after = None
    primary = Harness()
    row = run_assessment_workers(processor, db, assessment_id, primary, until=lambda r: r["status"] == "completed")
    assert row["status"] == "completed", row["error"]
    return assessment_id, scan_id, processor, primary


def _verification_state(db, assessment_id):
    with db.connect() as conn:
        runs = conn.execute(
            "SELECT id, status, summary FROM workflows.assessment_verification_runs WHERE assessment_id = %s ORDER BY id",
            (assessment_id,),
        ).fetchall()
        rows = conn.execute(
            """
            SELECT id, run_id, finding_id, status, verdict, agreement, second_impact_level, level_agreement,
                   attempts, validation
            FROM workflows.assessment_finding_verifications WHERE assessment_id = %s ORDER BY id
            """,
            (assessment_id,),
        ).fetchall()
    return runs, rows


def test_a_refresh_with_verification_rows_passes_the_integrity_check_and_keeps_the_section(
    database,
    repo,
    tmp_path,  # noqa: F811
):
    from test_assessment_plan_extension_postgres import run_workers as run_assessment_workers
    from test_assessment_refresh_postgres import INITIAL, insert_vulnerabilities, request_refresh, vulnerability_answer

    db, created = database
    assessment_id, scan_id, processor, primary = _completed_assessment(db, created, repo, tmp_path)

    # A finished verification run whose second model disagrees with every verdict and level.
    run_id = create_run(db, assessment_id, run_filter=EVERY_FINDING, max_jobs=500)
    disagree = DisagreeingHarness()
    run_verifier(make_verifier(db, repo, tmp_path), db, [run_id], disagree, workers=3)
    assert run_row(db, run_id)["status"] == "completed"
    finished = verification_rows(db, run_id)
    assert finished and {item["status"] for item in finished} == {"completed"}
    assert any(item["agreement"] == "disagree" for item in finished)
    assert {item["second_impact_level"] for item in finished} == {"informational"}
    # A second run that stays pending through the refresh: its jobs are not assessment jobs.
    pending_run = create_run(db, assessment_id, run_filter=EVERY_FINDING, max_jobs=500)
    section_before = report(db, assessment_id)["verifications"]
    assert section_before["runs"] and section_before["findings"]
    verification_before = _verification_state(db, assessment_id)

    with db.connect() as conn:
        findings_before = conn.execute(
            "SELECT count(*) AS n FROM workflows.assessment_findings WHERE assessment_id = %s", (assessment_id,)
        ).fetchone()["n"]
        insert_vulnerabilities(conn, scan_id, [vulnerability_answer(index) for index in range(INITIAL, INITIAL + 4)])
    request_refresh(db, assessment_id)
    row = run_assessment_workers(processor, db, assessment_id, primary, until=lambda r: r["status"] == "completed")
    assert row["status"] == "completed", (row["status"], row["stage"], row["error"])

    # (a) The round passed its integrity check, compared against the findings only.
    integrity = row["configuration"]["refreshes"][-1]["integrity"]
    assert integrity["checked"] is True and integrity["passed"] is True, integrity
    assert integrity["violations"] == 0, integrity
    assert integrity["findings_before"] == findings_before

    # (a) The round's report kept the section (migration 046 trigger), unchanged, and the completed status.
    stored = report(db, assessment_id)
    assert stored["verifications"] == section_before
    assert stored["refreshes"][-1]["state"] == "completed"
    assert stored["assessment"]["status"] == "completed"
    # The refresh neither touched nor scheduled verification work.
    assert _verification_state(db, assessment_id) == verification_before
    assert run_row(db, pending_run)["status"] == "pending"
    assert {item["status"] for item in verification_rows(db, pending_run)} == {"pending"}

    # The pending run still runs afterwards and its section replaces the older one.
    run_verifier(make_verifier(db, repo, tmp_path), db, [pending_run], VerifyHarness(), workers=2)
    assert run_row(db, pending_run)["status"] == "completed"
    section = report(db, assessment_id)["verifications"]
    assert [item["id"] for item in section["runs"]] == [run_id, pending_run]


def test_the_integrity_snapshot_ignores_verification_tables(database, repo, tmp_path):  # noqa: F811
    """(b) Second opinions never enter the snapshot or count as a changed decision."""

    db, created = database
    assessment_id, ids = seed_completed(db, created)
    store = PostgresAssessmentStore(db)
    with db.connect() as conn:
        before = store.load_findings(conn, assessment_id)
    snapshot = take_snapshot(before, round_number=1, taken_at=datetime.now(timezone.utc).isoformat())
    assert sorted(row[0] for row in snapshot["findings"]) == sorted(ids.values())

    run_id = create_run(db, assessment_id, run_filter=EVERY_FINDING, max_jobs=500)
    flipped = {"confirmed": "false_positive", "false_positive": "confirmed"}
    harness = VerifyHarness(
        verdicts={title: flipped.get(verdict, "confirmed") for title, _l, verdict, *_rest in _findings()},
        levels={title: {"assessed_impact_level": "low", "level_rationale": "x"} for title, *_rest in _findings()},
    )
    run_verifier(make_verifier(db, repo, tmp_path), db, [run_id], harness, workers=2)
    rows = verification_rows(db, run_id)
    assert rows and any(item["agreement"] == "disagree" for item in rows)

    with db.connect() as conn:
        after = store.load_findings(conn, assessment_id)
    # Same findings, no verification column read into them, no violation.
    assert [record["id"] for record in after] == [record["id"] for record in before]
    assert not any("verification" in key or "second_" in key for record in after for key in record)
    result = check_integrity(snapshot, after, targets=())
    assert result["checked"] is True and result["passed"] is True and result["violations"] == 0, result
    assert take_snapshot(after, round_number=1, taken_at=snapshot["taken_at"]) == snapshot
    assert SNAPSHOT_KEY == "integrity_snapshot"


def _findings():
    from test_assessment_verification_postgres import FINDINGS

    return FINDINGS


def _insert_job(conn, assessment_id, stage, target_key, target, status="pending"):
    from psycopg.types.json import Jsonb

    return int(
        conn.execute(
            """
            INSERT INTO workflows.assessment_jobs (assessment_id, stage, target_key, kind, target, status, available_at)
            VALUES (%s, %s, %s, 'model', %s, %s, now() - interval '1 minute')
            RETURNING id
            """,
            (assessment_id, stage, target_key, Jsonb(target), status),
        ).fetchone()["id"]
    )


def test_verification_claims_are_independent_of_the_round_scoped_assessment_claim(
    database,
    repo,
    tmp_path,  # noqa: F811
):
    """(c) Both queues inside one active refresh round: neither claim sees the other's jobs."""

    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id, run_filter=EVERY_FINDING, max_jobs=500)
    targets = len(verification_rows(db, run_id))
    assert targets > 1

    assessments = PostgresAssessmentStore(db)
    verifications = PostgresVerificationStore(db)
    with db.connect() as conn:
        # The assessment is inside refresh round 2: one job of the round, one re-queued job of an earlier run.
        conn.execute(
            """
            UPDATE public.security_assessments
            SET status = 'running', stage = 'validation',
                configuration = configuration || '{"refreshes": [{"round": 1, "state": "completed"},
                                                                  {"round": 2, "state": "requested"}]}'::jsonb
            WHERE id = %s
            """,
            (assessment_id,),
        )
        earlier = _insert_job(conn, assessment_id, "validation", "validation:earlier", {"finding_id": ids["Alpha"]})
        in_round = _insert_job(
            conn, assessment_id, "validation", "refresh-2:validation:x", {"finding_id": ids["Bravo"], "refresh": 2}
        )
        conn.commit()

    now = datetime.now(timezone.utc)
    with db.connect() as conn:
        # Pending verification jobs are not counted for the assessment stage, scoped or not.
        assert assessments.count_open_jobs(conn, assessment_id, "validation", refresh_round=2) == 1
        assert assessments.count_open_jobs(conn, assessment_id, "validation") == 2
        # A verification job is claimed while the assessment runs a refresh round.
        verification_job = verifications.claim_job(conn, now=now)
        assert verification_job is not None and int(verification_job["run_id"]) == run_id
        # The round-scoped assessment claim takes the round's job, never the earlier one or a verification row.
        claimed = assessments.claim_job(conn, assessment_id, "validation", now=now, serial=False, refresh_round=2)
        assert claimed is not None and int(claimed["id"]) == in_round
        assert assessments.claim_job(conn, assessment_id, "validation", now=now, serial=False, refresh_round=2) is None
        # A serial claim inside the round is not blocked by the running verification job.
        assert assessments.count_open_jobs(conn, assessment_id, "validation", refresh_round=2) == 1
        # Verification claims keep going regardless of the assessment's claim scope.
        second = verifications.claim_job(conn, now=now)
        assert second is not None and int(second["id"]) != int(verification_job["id"])
        conn.rollback()

    # End to end: the verification run completes while the assessment sits in the round; the assessment
    # jobs (the round's and the earlier run's) are left exactly as they were.
    run_verifier(make_verifier(db, repo, tmp_path), db, [run_id], VerifyHarness(), workers=2)
    assert run_row(db, run_id)["status"] == "completed"
    assert {item["status"] for item in verification_rows(db, run_id)} == {"completed"}
    with db.connect() as conn:
        statuses = {
            int(item["id"]): item["status"]
            for item in conn.execute(
                "SELECT id, status FROM workflows.assessment_jobs WHERE assessment_id = %s", (assessment_id,)
            ).fetchall()
        }
    assert statuses == {earlier: "pending", in_round: "pending"}
