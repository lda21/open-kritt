"""End to end on PostgreSQL: refresh a completed assessment after its member scan gained findings.

A full assessment (every stage, ASVS level 1) runs on real tables with several worker
threads sharing one processor, as the engine runs them. The member scan then gains
findings (as scan continuation after a job limit produces them), a refresh round is
requested exactly as the backend action writes it, and the workers run again. The
test checks that only the new findings cost model jobs, that no earlier verdict, rank
or job changed, that the ranking is one gapless order, and that a provider block in
the refresh is never resent. The model is a stub; no network is used.

Skipped unless ``OPENKRITT_TEST_DATABASE_URL`` points at a database with the
``database/init`` migrations applied. Every row the tests create is deleted afterwards.
"""

from __future__ import annotations

import json
import os
import threading
from contextlib import contextmanager

import pytest
from assessment_fakes import FakeResult, stage_of
from test_assessment_parallel_ranking import evidence_responder
from test_assessment_plan_extension_postgres import (
    assessment,
    execute,
    findings,
    jobs,
    make_processor,
    run_workers,
)
from test_assessment_processor import (
    APP_SOURCE,
    applicability_responder,
    contract_finding,
    dedupe_responder,
    requirements_responder,
    validation_payload,
)

from open_kritt_engine.assessments.processor import CYBER_SAFETY_BLOCK_MARKER
from open_kritt_engine.harnesses import HarnessError

DATABASE_URL = os.getenv("OPENKRITT_TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="OPENKRITT_TEST_DATABASE_URL is not set")

WORKERS = 4
INITIAL = 24
ADDED = 9
CWES = ("CWE-89", "CWE-79", "CWE-22", "CWE-918")


class Database:
    def __init__(self, url):
        self.url = url

    @contextmanager
    def connect(self):
        psycopg = pytest.importorskip("psycopg")
        from psycopg.rows import dict_row

        with psycopg.connect(self.url, row_factory=dict_row) as conn:
            yield conn


@pytest.fixture(autouse=True)
def runtime(monkeypatch):
    from open_kritt_engine.assessments import processor as processor_module

    monkeypatch.setattr(processor_module, "image_workspace_enabled", lambda **_: False)
    monkeypatch.setenv("ENGINE_RETRY_COUNT", "2")
    monkeypatch.setenv("ENGINE_CYBER_SAFETY_RETRY_COUNT", "0")
    monkeypatch.delenv("ENGINE_ASSESSMENT_RANKING_GUARD_RETRIES", raising=False)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text(APP_SOURCE)
    return root


@pytest.fixture
def database():
    db = Database(DATABASE_URL)
    created: list[int] = []
    yield db, created
    if os.getenv("OPENKRITT_TEST_KEEP_ROWS"):
        return
    with db.connect() as conn:
        for assessment_id in created:
            row = conn.execute(
                "DELETE FROM public.security_assessments WHERE id = %s RETURNING scan_ids, configuration",
                (assessment_id,),
            ).fetchone()
            if row:
                conn.execute("DELETE FROM workflows.vulnerabilities WHERE scan_id = ANY(%s)", (list(row["scan_ids"]),))
                conn.execute("DELETE FROM public.scans WHERE id = ANY(%s)", (list(row["scan_ids"]),))
                ranker_id = (row["configuration"] or {}).get("severity_ranker_id")
                if ranker_id:
                    conn.execute("DELETE FROM public.severity_rankers WHERE id = %s", (ranker_id,))


def vulnerability_answer(index):
    cwe = CWES[index % len(CWES)]
    return contract_finding(
        title=f"Finding {index}",
        summary=f"Weakness number {index}.",
        cwe=cwe,
        file_path=f"src/module_{index}.py",
        line=10 + index,
        evidence_locations=[f"src/module_{index}.py:{10 + index}"],
        trigger_flow=[f"src/module_{index}.py:{10 + index} handler - sink"],
    )


def insert_vulnerabilities(conn, scan_id, answers, *, canonical=True):
    from psycopg.types.json import Jsonb

    for answer in answers:
        conn.execute(
            """
            INSERT INTO workflows.vulnerabilities
                (scan_id, workflow_id, scan_metadata_id, prev_id, json_answer, dedupe_is_canonical)
            VALUES (%s, 1, 0, 0, %s, %s)
            """,
            (scan_id, Jsonb(answer), canonical),
        )


def seed(db, created):
    from psycopg.types.json import Jsonb

    with db.connect() as conn:
        scan_id = conn.execute(
            """
            INSERT INTO public.scans
                (workflow_id, post_script_id, repo_full, commit_sha, repo_scope, dependencies, configuration,
                 model, harness, status, scopes)
            VALUES (1, 1, 'example/app', 'abc123', 'full', '{}', '{}', 'example/model', 'codex', 'completed',
                    '{"files": [], "lines": []}')
            RETURNING id
            """
        ).fetchone()["id"]
        insert_vulnerabilities(conn, scan_id, [vulnerability_answer(index) for index in range(INITIAL)])
        ranker_id = conn.execute(
            """
            INSERT INTO public.severity_rankers (name, content, mode, scoring)
            VALUES ('Neutral severity refresh e2e', 'rubric', 'neutral', 'cvss4_evidence') RETURNING id
            """
        ).fetchone()["id"]
        configuration = {"job_limit": 400, "severity_ranker_id": ranker_id}
        assessment_id = conn.execute(
            """
            INSERT INTO public.security_assessments
                (name, repo_full, commit_sha, status, stage, scan_ids, asvs_level, configuration, model,
                 model_provider, harness, thinking_effort)
            VALUES ('refresh e2e', 'example/app', 'abc123', 'pending', 'collect', %s, 1, %s, 'model-x',
                    'provider-x', 'codex', 'medium')
            RETURNING id
            """,
            ([scan_id], Jsonb(configuration)),
        ).fetchone()["id"]
        created.append(assessment_id)
    return assessment_id, scan_id


class Harness:
    """Thread-safe stub for every stage; validation is blocked for titles in ``block``."""

    def __init__(self, block=()):
        self.lock = threading.Lock()
        self.calls: list[dict] = []
        self.block = tuple(block)

    def run(self, *, prompt, schema, repo_dir, model, thinking_effort, env, runner_image=None, **_):
        stage = stage_of(prompt)
        with self.lock:
            self.calls.append({"stage": stage, "prompt": prompt})
        if stage == "validation":
            if any(f'"title":"{title}"' in prompt for title in self.block):
                raise HarnessError("blocked", code="cyber_safety_blocked")
            return FakeResult(payload=validation_payload(), usage={"input_tokens": 1, "output_tokens": 1})
        responder = {
            "dedupe": dedupe_responder,
            "ranking": lambda prompt, schema, call_index: evidence_responder(prompt),
            "applicability": applicability_responder,
            "requirements": requirements_responder,
        }[stage]
        return FakeResult(payload=responder(prompt, schema, 0), usage={"input_tokens": 1, "output_tokens": 1})

    def count(self, stage=None):
        with self.lock:
            return sum(1 for call in self.calls if stage is None or call["stage"] == stage)


def request_refresh(db, assessment_id, *, job_limit=None):
    """The backend refresh action (backend/src/lib/assessmentRefresh.js), as SQL."""

    execute(
        db,
        """
        UPDATE public.security_assessments
        SET configuration = jsonb_set(
                CASE WHEN %s::int IS NULL THEN configuration
                     ELSE jsonb_set(configuration, '{job_limit}', to_jsonb(%s::int)) END,
                '{refreshes}',
                coalesce(configuration->'refreshes', '[]'::jsonb) || jsonb_build_array(jsonb_build_object(
                    'round', jsonb_array_length(coalesce(configuration->'refreshes', '[]'::jsonb)) + 1,
                    'state', 'requested', 'requested_at', now()))),
            status = 'pending', stage = 'collect', error = NULL, updated_at = now()
        WHERE id = %s
        """,
        (job_limit, job_limit, assessment_id),
    )


def snapshot(db, assessment_id):
    return {
        row["id"]: (row["is_canonical"], row["canonical_id"], row["validation_verdict"], row["validation"])
        for row in findings(db, assessment_id)
    }


def ranks(db, assessment_id):
    rows = [row for row in findings(db, assessment_id) if row["rank"] is not None]
    return [row["id"] for row in sorted(rows, key=lambda row: row["rank"])], sorted(row["rank"] for row in rows)


def completed(row):
    return row["status"] == "completed"


def test_refresh_on_postgres_costs_only_the_new_findings(database, repo, tmp_path):
    db, created = database
    assessment_id, scan_id = seed(db, created)
    processor = make_processor(db, repo, tmp_path)
    processor.halt_after = None
    harness = Harness()

    row = run_workers(processor, db, assessment_id, harness, until=completed, workers=WORKERS)
    assert row["status"] == "completed", row["error"]
    first = {stage: harness.count(stage) for stage in ("dedupe", "validation", "ranking", "requirements")}
    assert first["validation"] == INITIAL
    before = snapshot(db, assessment_id)
    order_before, _ = ranks(db, assessment_id)
    jobs_before = {job["id"]: (job["status"], job["output_json"]) for job in jobs(db, assessment_id)}
    sections_total = len(jobs(db, assessment_id, "requirements"))

    with db.connect() as conn:
        insert_vulnerabilities(
            conn, scan_id, [vulnerability_answer(index) for index in range(INITIAL, INITIAL + ADDED)]
        )
        # An exact repeat of an assessed finding, a near repeat that only the model can merge,
        # and a scan-level duplicate (never collected).
        insert_vulnerabilities(conn, scan_id, [vulnerability_answer(0)])
        near = vulnerability_answer(4)
        near.update(title="Near repeat of finding 4", line=23, evidence_locations=["src/module_4.py:23"])
        insert_vulnerabilities(conn, scan_id, [near])
        insert_vulnerabilities(conn, scan_id, [vulnerability_answer(1)], canonical=False)
    request_refresh(db, assessment_id)
    calls_before = harness.count()
    row = run_workers(processor, db, assessment_id, harness, until=completed, workers=WORKERS)
    assert row["status"] == "completed", row["error"]
    assert row["configuration"]["refreshes"][0]["state"] == "completed"

    after = snapshot(db, assessment_id)
    for finding_id, values in before.items():
        assert after[finding_id] == values
    for job_id, values in jobs_before.items():
        job = next(job for job in jobs(db, assessment_id, kind=None) if job["id"] == job_id)
        if job["kind"] != "plan":
            assert (job["status"], job["output_json"]) == values

    new_rows = [row for row in findings(db, assessment_id) if row["id"] not in before]
    assert len(new_rows) == ADDED + 2
    duplicate = next(row for row in new_rows if row["finding"].get("title") == "Finding 0")
    assert duplicate["is_canonical"] is False and duplicate["dedupe_method"] == "exact"
    near_row = next(row for row in new_rows if row["finding"].get("title") == "Near repeat of finding 4")
    assert near_row["is_canonical"] is False and near_row["dedupe_method"] == "llm"
    assert before[near_row["canonical_id"]][0] is True
    # One dedupe job compared the near repeat with the decided findings of its file.
    assert harness.count("dedupe") - first["dedupe"] == 1
    new_canonical = [row for row in new_rows if row["is_canonical"]]
    assert len(new_canonical) == ADDED
    assert all(row["validation_verdict"] == "confirmed" for row in new_canonical)

    # Validation and ranking ran only for the new canonical findings.
    assert harness.count("validation") - first["validation"] == ADDED
    refresh_ranking_targets = set()
    for call in harness.calls[calls_before:]:
        if call["stage"] == "ranking":
            from test_assessment_parallel_ranking import target_ids_of

            refresh_ranking_targets.update(target_ids_of(call["prompt"]))
    assert refresh_ranking_targets == {row["id"] for row in new_canonical}
    assert harness.count("applicability") == 1
    refresh_sections = harness.count("requirements") - first["requirements"]
    assert 0 < refresh_sections < sections_total

    # One gapless order; findings ranked before keep their relative order.
    order, positions = ranks(db, assessment_id)
    assert positions == list(range(1, INITIAL + ADDED + 1))
    assert [item for item in order if item in set(order_before)] == order_before

    with db.connect() as conn:
        report = conn.execute(
            "SELECT report, report_markdown FROM public.security_assessments WHERE id = %s", (assessment_id,)
        ).fetchone()
    stages = report["report"]["refreshes"][0]["stages"]
    assert stages["collect"]["planned"] == 1
    assert stages["validation"]["planned_findings"] == ADDED
    assert stages["requirements"]["planned"] == refresh_sections
    assert "## Refresh history" in report["report_markdown"]


def severities(db, assessment_id):
    return {
        row["id"]: (row["severity"], row["impact_level"], row["rank"])
        for row in findings(db, assessment_id)
        if row["is_canonical"]
    }


def test_refresh_on_postgres_keeps_every_rank_after_a_plan_extension(database, repo, tmp_path):
    """A completed assessment whose validation plan was extended in its run is refreshed.

    Such a plan names the findings that were validated late in ``rerank_finding_ids``; they
    were ranked again in that run. The refresh ranks only its new findings, so it must not
    drop the severity, level and rank of any finding ranked before.
    """

    db, created = database
    assessment_id, scan_id = seed(db, created)
    processor = make_processor(db, repo, tmp_path)
    processor.halt_after = None
    harness = Harness()
    row = run_workers(processor, db, assessment_id, harness, until=completed, workers=WORKERS)
    assert row["status"] == "completed", row["error"]
    before = severities(db, assessment_id)
    assert len(before) == INITIAL
    assert all(severity is not None and level and rank for severity, level, rank in before.values())
    order_before, _ = ranks(db, assessment_id)
    # The validation plan as a plan extension leaves it on an engine without the fix.
    execute(
        db,
        """
        UPDATE workflows.assessment_jobs
        SET output_json = output_json || jsonb_build_object('rerank_finding_ids', %s::jsonb)
        WHERE assessment_id = %s AND stage = 'validation' AND kind = 'plan'
        """,
        (json.dumps(sorted(before)), assessment_id),
    )

    with db.connect() as conn:
        insert_vulnerabilities(
            conn, scan_id, [vulnerability_answer(index) for index in range(INITIAL, INITIAL + ADDED)]
        )
    request_refresh(db, assessment_id)
    ranking_before = harness.count("ranking")
    row = run_workers(processor, db, assessment_id, harness, until=completed, workers=WORKERS)
    assert row["status"] == "completed", row["error"]

    after = severities(db, assessment_id)
    lost = [finding_id for finding_id in before if after[finding_id][2] is None]
    assert lost == [], f"{len(lost)} finding(s) ranked before the refresh lost their rank"
    for finding_id, (severity, level, _rank) in before.items():
        assert after[finding_id][:2] == (severity, level)
    new_ids = set(after) - set(before)
    assert len(new_ids) == ADDED
    assert all(after[finding_id][0] is not None and after[finding_id][1] for finding_id in new_ids)
    order, positions = ranks(db, assessment_id)
    assert positions == list(range(1, INITIAL + ADDED + 1))
    assert [item for item in order if item in before] == order_before
    # Only the new findings cost ranking jobs.
    assert harness.count("ranking") - ranking_before == (ADDED + 19) // 20

    with db.connect() as conn:
        report = conn.execute(
            "SELECT report FROM public.security_assessments WHERE id = %s", (assessment_id,)
        ).fetchone()["report"]
    items = report["findings"]["items"]
    assert len(items) == INITIAL + ADDED
    assert all(item["rank"] is not None and item["impact_level"] for item in items)
    assert report["refreshes"][0]["stages"]["ranking"]["ranked"] == ADDED
    assert "ranks_reset_finding_ids" not in report["refreshes"][0]["stages"]["validation"]


def test_refresh_block_on_postgres_is_never_resent(database, repo, tmp_path):
    db, created = database
    assessment_id, scan_id = seed(db, created)
    processor = make_processor(db, repo, tmp_path)
    processor.halt_after = None
    harness = Harness(block=(f"Finding {INITIAL}",))
    assert run_workers(processor, db, assessment_id, harness, until=completed, workers=WORKERS)["status"] == "completed"

    with db.connect() as conn:
        insert_vulnerabilities(conn, scan_id, [vulnerability_answer(index) for index in range(INITIAL, INITIAL + 3)])
    request_refresh(db, assessment_id)
    row = run_workers(processor, db, assessment_id, harness, until=completed, workers=WORKERS)
    assert row["status"] == "failed"
    blocked = [
        job for job in jobs(db, assessment_id, "validation") if CYBER_SAFETY_BLOCK_MARKER in (job["error"] or "")
    ]
    assert len(blocked) == 1 and blocked[0]["target_key"].startswith("refresh-1:")
    sent = harness.count("validation")

    # Resume as the API does (PATCH status pending): failed jobs except blocked ones are reset.
    execute(
        db,
        """
        UPDATE workflows.assessment_jobs SET status = 'pending', error = NULL
        WHERE assessment_id = %s AND stage = %s AND status = 'failed' AND kind <> 'plan'
          AND NOT coalesce(error, '') LIKE %s
        """,
        (assessment_id, row["stage"], f"%{CYBER_SAFETY_BLOCK_MARKER}%"),
    )
    execute(
        db, "UPDATE public.security_assessments SET status = 'pending', error = NULL WHERE id = %s", (assessment_id,)
    )
    row = run_workers(processor, db, assessment_id, harness, until=completed, workers=WORKERS)
    assert row["status"] == "completed", row["error"]
    assert harness.count("validation") == sent
    assert assessment(db, assessment_id)["configuration"]["refreshes"][0]["state"] == "completed"
