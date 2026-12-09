"""End to end on PostgreSQL: a plan cut by the job limit is extended once the limit is raised.

Reproduces the shape of an assessment that the job limit cut in its ranking stage
(validation planned 0 of N findings, ranking plan cut with some batches completed, one
running and the rest pending), raises ``configuration.job_limit`` and resumes it with
several real worker threads sharing one processor, as the engine runs them. The model
is a stub; no network is used.

Skipped unless ``OPENKRITT_TEST_DATABASE_URL`` points at a database with the
``database/init`` migrations applied. The tests commit (the workers use their own
connections); every assessment they create is deleted afterwards.
"""

from __future__ import annotations

import os
import random
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from assessment_fakes import FakeResult, fake_prepare_workspace, stage_of
from test_assessment_parallel_ranking import evidence_responder, target_ids_of
from test_assessment_processor import APP_SOURCE, contract_finding, validation_payload

from open_kritt_engine.assessments import processor as processor_module
from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.db import PostgresAssessmentStore
from open_kritt_engine.assessments.processor import CYBER_SAFETY_BLOCK_MARKER, PLAN_KEY, AssessmentProcessor
from open_kritt_engine.assessments.ranking import LEVEL_ORDER, RANKING_BATCH_SIZE
from open_kritt_engine.assessments.refresh import active_refresh
from open_kritt_engine.harnesses import HarnessError
from open_kritt_engine.runtime_config import ensure_runtime_config_file

DATABASE_URL = os.getenv("OPENKRITT_TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="OPENKRITT_TEST_DATABASE_URL is not set")

WORKERS = 6
CANONICAL = 200
MEMBERS = 20
DEDUPE_JOBS = 12
COMPLETED_BATCHES = 3
PENDING_BATCHES = 4
# Ranking batches the cut plan holds: the completed ones, the running one and the pending ones.
PLANNED_BATCHES = COMPLETED_BATCHES + 1 + PENDING_BATCHES
CUT_LIMIT = DEDUPE_JOBS + PLANNED_BATCHES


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
    monkeypatch.setattr(processor_module, "image_workspace_enabled", lambda **_: False)
    monkeypatch.setenv("ENGINE_RETRY_COUNT", "2")
    monkeypatch.setenv("ENGINE_CYBER_SAFETY_RETRY_COUNT", "0")
    monkeypatch.delenv("ENGINE_ASSESSMENT_RANKING_GUARD_RETRIES", raising=False)
    monkeypatch.delenv("ENGINE_POST_PROCESS_MAX_INPUT_CHARS", raising=False)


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
                conn.execute("DELETE FROM public.scans WHERE id = ANY(%s)", (list(row["scan_ids"]),))
                ranker_id = (row["configuration"] or {}).get("severity_ranker_id")
                if ranker_id:
                    conn.execute("DELETE FROM public.severity_rankers WHERE id = %s", (ranker_id,))


# -- the production shape ---------------------------------------------------------------


def seed(db, created, *, false_positive_every=9, job_limit=CUT_LIMIT, running_started_minutes_ago=10):
    """An assessment in its ranking stage that the job limit cut: see the module docstring."""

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
        ranker_id = conn.execute(
            """
            INSERT INTO public.severity_rankers (name, content, mode, scoring)
            VALUES ('Neutral severity e2e', 'rubric', 'neutral', 'cvss4_evidence') RETURNING id
            """
        ).fetchone()["id"]
        configuration = {"job_limit": job_limit, "severity_ranker_id": ranker_id, "stages": {"requirements": False}}
        assessment_id = conn.execute(
            """
            INSERT INTO public.security_assessments
                (name, repo_full, commit_sha, status, stage, scan_ids, asvs_level, configuration, model,
                 model_provider, harness, thinking_effort, started_at)
            VALUES ('e2e', 'example/app', 'abc123', 'running', 'ranking', %s, 1, %s, 'model-x', 'provider-x',
                    'codex', 'medium', now())
            RETURNING id
            """,
            ([scan_id], Jsonb(configuration)),
        ).fetchone()["id"]
        created.append(assessment_id)

        canonical: list[int] = []
        for index in range(CANONICAL):
            canonical.append(
                conn.execute(
                    """
                    INSERT INTO workflows.assessment_findings
                        (assessment_id, source_kind, source_scan_id, finding, fingerprint, cluster_id, is_canonical,
                         dedupe_method, dedupe_reason, cwe, cwe_status, finding_class)
                    VALUES (%s, 'scan_finding', %s, %s, %s, %s, true, 'singleton', 'unique', 'CWE-89', 'known',
                            'vulnerability')
                    RETURNING id
                    """,
                    (
                        assessment_id,
                        scan_id,
                        Jsonb(contract_finding(title=f"Finding {index}")),
                        f"fp-{index}",
                        f"cluster-{index}",
                    ),
                ).fetchone()["id"]
            )
        false_positives = canonical[::false_positive_every]
        for finding_id in false_positives:
            conn.execute(
                "UPDATE workflows.assessment_findings SET finding = jsonb_set(finding, '{title}', %s) WHERE id = %s",
                (Jsonb(f"FP marker {finding_id}"), finding_id),
            )
        members: list[int] = []
        for index in range(MEMBERS):
            canonical_id = canonical[index * 3]
            members.append(
                conn.execute(
                    """
                    INSERT INTO workflows.assessment_findings
                        (assessment_id, source_kind, source_scan_id, finding, fingerprint, cluster_id, is_canonical,
                         canonical_id, dedupe_method, dedupe_reason, cwe, cwe_status, finding_class)
                    VALUES (%s, 'scan_finding', %s, %s, %s, %s, false, %s, 'llm', 'same root cause', 'CWE-89',
                            'known', 'vulnerability')
                    RETURNING id
                    """,
                    (
                        assessment_id,
                        scan_id,
                        Jsonb(contract_finding(title=f"Member {index}")),
                        f"member-{index}",
                        f"cluster-{index * 3}",
                        canonical_id,
                    ),
                ).fetchone()["id"]
            )
        conn.execute(
            "UPDATE workflows.assessment_findings SET canonical_id = id WHERE assessment_id = %s AND is_canonical",
            (assessment_id,),
        )
        # The completed ranking batches ranked the first findings without any validation.
        ranked = canonical[: COMPLETED_BATCHES * RANKING_BATCH_SIZE]
        for position, finding_id in enumerate(ranked, start=1):
            conn.execute(
                """
                UPDATE workflows.assessment_findings
                SET rank = %s, impact_level = 'critical', severity = %s WHERE id = %s
                """,
                (position, Jsonb({"root_bug": "b", "rank": position}), finding_id),
            )

        def job(stage, key, *, kind="model", status="pending", target=None, output=None, started=None):
            conn.execute(
                """
                INSERT INTO workflows.assessment_jobs
                    (assessment_id, stage, target_key, kind, target, status, output_json, started_at, finished_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s,
                        CASE WHEN %s IN ('completed', 'skipped') THEN now() END)
                """,
                (
                    assessment_id,
                    stage,
                    key,
                    kind,
                    Jsonb(target or {}),
                    status,
                    Jsonb(output) if output is not None else None,
                    started,
                    status,
                ),
            )

        job("dedupe", PLAN_KEY, kind="plan", status="completed", output={"planned": DEDUPE_JOBS, "skipped": 0})
        for index in range(DEDUPE_JOBS):
            job("dedupe", f"block-{index:04d}", status="completed", output={"clusters": []})
        job(
            "validation",
            PLAN_KEY,
            kind="plan",
            status="completed",
            output={
                "planned": 0,
                "planned_findings": 0,
                "skipped": CANONICAL,
                "skipped_finding_ids": canonical,
                "skipped_reason": "job_limit",
                "budget": 0,
                "remaining": 0,
            },
        )
        needed = (CANONICAL + RANKING_BATCH_SIZE - 1) // RANKING_BATCH_SIZE
        job(
            "ranking",
            PLAN_KEY,
            kind="plan",
            status="completed",
            output={
                "planned": PLANNED_BATCHES,
                "skipped": needed - PLANNED_BATCHES,
                "skipped_reason": "job_limit",
                "budget": PLANNED_BATCHES,
                "remaining": PLANNED_BATCHES,
            },
        )
        for index in range(1, COMPLETED_BATCHES + 1):
            ids = canonical[(index - 1) * RANKING_BATCH_SIZE : index * RANKING_BATCH_SIZE]
            job(
                "ranking",
                f"batch-{index:04d}",
                status="completed",
                target={"batch": index, "finding_ids": ids},
                output={"updates": []},
            )
        running = COMPLETED_BATCHES + 1
        job(
            "ranking",
            f"batch-{running:04d}",
            status="running",
            target={
                "batch": running,
                "finding_ids": canonical[COMPLETED_BATCHES * RANKING_BATCH_SIZE : running * RANKING_BATCH_SIZE],
            },
            started=datetime.now(timezone.utc) - timedelta(minutes=running_started_minutes_ago),
        )
        for index in range(running + 1, PLANNED_BATCHES + 1):
            job("ranking", f"batch-{index:04d}", target={"batch": index})
    return SimpleNamespace(
        id=assessment_id,
        canonical=canonical,
        members=members,
        false_positives=set(false_positives),
        ranked_before=set(ranked),
        configuration=configuration,
    )


# -- harness and workers ----------------------------------------------------------------


class StubHarness:
    """Thread-safe stub model: validation verdicts by title, evidence-scored ranking."""

    def __init__(self, *, jitter=0.003, gate=None, block_validation_titles=()):
        self.lock = threading.Lock()
        self.calls: list[dict] = []
        self.jitter = jitter
        self.gate = gate
        self.block_validation_titles = tuple(block_validation_titles)
        self.blocked_sent = 0

    def run(self, *, prompt, schema, repo_dir, model, thinking_effort, env, runner_image=None, **_):
        stage = stage_of(prompt)
        call = {"stage": stage, "at": time.monotonic(), "thread": threading.get_ident()}
        if stage == "ranking":
            call["targets"] = target_ids_of(prompt)
        with self.lock:
            self.calls.append(call)
        if self.gate is not None:
            self.gate(stage, prompt)
        if self.jitter:
            time.sleep(random.random() * self.jitter)
        if stage == "validation":
            if any(f'"title":"{title}"' in prompt for title in self.block_validation_titles):
                with self.lock:
                    self.blocked_sent += 1
                raise HarnessError("blocked", code="cyber_safety_blocked")
            verdict = "false_positive" if '"title":"FP marker' in prompt else "confirmed"
            return FakeResult(payload=validation_payload(verdict), usage={"input_tokens": 1, "output_tokens": 1})
        if stage == "ranking":
            return FakeResult(payload=evidence_responder(prompt), usage={"input_tokens": 1, "output_tokens": 1})
        raise AssertionError(f"unexpected model call for stage {stage}")

    def of(self, stage):
        with self.lock:
            return [call for call in self.calls if call["stage"] == stage]


class HaltingProcessor(AssessmentProcessor):
    """Stops the assessment as soon as ``halt_after`` finishes, so the workers stop there."""

    halt_after = "ranking"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.finalized: dict[str, float] = {}
        self.ranked_at_finalize: dict[str, int] = {}

    def _finalize_stage(self, conn, assessment, stage, post_commit):
        next_stage = super()._finalize_stage(conn, assessment, stage, post_commit)
        self.finalized[stage] = time.monotonic()
        self.ranked_at_finalize[stage] = self.store.count_ranked_findings(conn, int(assessment["id"]))
        if stage == self.halt_after:
            conn.execute(
                "UPDATE public.security_assessments SET status = 'stopped' WHERE id = %s", (int(assessment["id"]),)
            )
        return next_stage


def make_processor(db, repo, tmp_path, *, started_at=None, audit=True):
    # The engine writes its runtime file at startup, before any worker thread runs.
    ensure_runtime_config_file(str(tmp_path / "data"))
    config = SimpleNamespace(data_dir=str(tmp_path / "data"), checkout_cache_dir=None, github_token=None)
    return HaltingProcessor(
        store=PostgresAssessmentStore(db),
        config=config,
        catalog=load_catalog(),
        prepare_workspace=fake_prepare_workspace(str(repo)),
        engine_started_at=started_at or datetime.now(timezone.utc),
        audit_enabled=audit,
    )


def assessment(db, assessment_id):
    with db.connect() as conn:
        return conn.execute(
            "SELECT status, stage, error, configuration FROM public.security_assessments WHERE id = %s",
            (assessment_id,),
        ).fetchone()


def findings(db, assessment_id):
    with db.connect() as conn:
        return conn.execute(
            "SELECT * FROM workflows.assessment_findings WHERE assessment_id = %s ORDER BY id", (assessment_id,)
        ).fetchall()


def jobs(db, assessment_id, stage=None, *, kind="model"):
    with db.connect() as conn:
        return conn.execute(
            """
            SELECT * FROM workflows.assessment_jobs
            WHERE assessment_id = %s AND (%s::text IS NULL OR stage = %s) AND (%s::text IS NULL OR kind = %s)
            ORDER BY id
            """,
            (assessment_id, stage, stage, kind, kind),
        ).fetchall()


def plan(db, assessment_id, stage):
    return jobs(db, assessment_id, stage, kind="plan")[0]["output_json"]


def execute(db, sql, params=()):
    with db.connect() as conn:
        conn.execute(sql, params)


def raise_limit(db, assessment_id, limit=5000):
    # What the operator runs: jsonb_set on the stored configuration.
    execute(
        db,
        """
        UPDATE public.security_assessments
        SET configuration = jsonb_set(configuration, '{job_limit}', to_jsonb(%s::int)), updated_at = now()
        WHERE id = %s
        """,
        (limit, assessment_id),
    )


def set_status(db, assessment_id, status):
    execute(
        db,
        "UPDATE public.security_assessments SET status = %s, updated_at = now() WHERE id = %s",
        (status, assessment_id),
    )


def run_workers(processor, db, assessment_id, harness, *, until, workers=WORKERS, timeout=240.0):
    """Run ``workers`` threads on one processor until ``until(row)`` holds or the assessment is not active."""

    errors: list[BaseException] = []
    done = threading.Event()

    def loop():
        try:
            while not done.is_set():
                row = assessment(db, assessment_id)
                if until(row) or row["status"] not in ("pending", "running"):
                    done.set()
                    return
                if not processor.process_once({"id": assessment_id}, lambda selection: harness):
                    time.sleep(0.005)
        except BaseException as exc:  # noqa: BLE001 - reported by the test
            errors.append(exc)
            done.set()

    threads = [threading.Thread(target=loop, daemon=True) for _ in range(workers)]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + timeout
    for thread in threads:
        thread.join(max(0.1, deadline - time.monotonic()))
    done.set()
    assert not [thread for thread in threads if thread.is_alive()], "workers did not finish"
    assert not errors, errors
    return assessment(db, assessment_id)


def dedupe_snapshot(db, assessment_id):
    rows = findings(db, assessment_id)
    columns = ("cluster_id", "is_canonical", "canonical_id", "dedupe_method", "dedupe_reason", "dedupe_details")
    return (
        {row["id"]: tuple(row[column] for column in columns) for row in rows},
        [
            (row["id"], row["status"], row["target_key"], row["output_json"], row["updated_at"])
            for row in jobs(db, assessment_id, "dedupe", kind=None)
        ],
    )


def assert_final_ranking(db, shape):
    rows = {row["id"]: row for row in findings(db, shape.id)}
    eligible = [finding_id for finding_id in shape.canonical if finding_id not in shape.false_positives]
    for finding_id in shape.false_positives:
        assert rows[finding_id]["validation_verdict"] == "false_positive"
        assert rows[finding_id]["rank"] is None, "a false positive is ranked"
    for finding_id in shape.members:
        assert rows[finding_id]["rank"] is None and rows[finding_id]["validation_verdict"] is None
    ranks = sorted(rows[finding_id]["rank"] for finding_id in eligible if rows[finding_id]["rank"] is not None)
    assert len(ranks) == len(eligible), "a finding was lost"
    assert ranks == list(range(1, len(eligible) + 1)), "ranks are not 1..N without gaps or duplicates"
    in_order = sorted(eligible, key=lambda finding_id: rows[finding_id]["rank"])
    levels = [LEVEL_ORDER[rows[finding_id]["impact_level"]] for finding_id in in_order]
    assert levels == sorted(levels)
    for finding_id in eligible:
        # Every severity was decided with the validation verdict.
        assert rows[finding_id]["validation_verdict"] == "confirmed"
        assert rows[finding_id]["severity"]["confidence"]["validation_verdict"] == "confirmed", finding_id
    ranking_plan = plan(db, shape.id, "ranking")
    assert ranking_plan["skipped"] == 0 and ranking_plan["skipped_reason"] is None
    assert "unranked_finding_ids" not in ranking_plan


def assert_one_validation_job_each(db, shape):
    validation = jobs(db, shape.id, "validation")
    per_finding: dict[int, int] = {}
    for row in validation:
        target = row["target"] or {}
        for finding_id in target.get("finding_ids") or [target.get("finding_id")]:
            per_finding[int(finding_id)] = per_finding.get(int(finding_id), 0) + 1
    assert per_finding == {finding_id: 1 for finding_id in shape.canonical}
    assert all(row["status"] == "completed" for row in validation), [
        (row["target_key"], row["status"], row["error"]) for row in validation if row["status"] != "completed"
    ]


def assert_each_finding_ranked_by_one_job(db, shape, harness, validation_done_at):
    """After validation, every eligible finding was the target of exactly one ranking request.

    A job retried with the same targets (output feedback) sends the same request again; that
    is one request here. Different requests never share a target.
    """

    requests = {frozenset(call["targets"]) for call in harness.of("ranking") if call["at"] >= validation_done_at}
    seen: dict[int, int] = {}
    for request in requests:
        for finding_id in request:
            seen[finding_id] = seen.get(finding_id, 0) + 1
    eligible = set(shape.canonical) - shape.false_positives
    assert {finding_id for finding_id, count in seen.items() if count > 1} == set(), "a finding was ranked twice"
    assert set(seen) == eligible
    merged = [
        job for job in jobs(db, shape.id, "ranking") if job["status"] == "completed" and job["started_at"] is not None
    ]
    union: list[int] = [
        int(update["id"])
        for job in merged
        for update in (job["output_json"] or {}).get("updates") or []
        if "impact_level" in update
    ]
    assert sorted(union) == sorted(eligible), "ranking job outputs do not cover each finding exactly once"


# -- tests ------------------------------------------------------------------------------


def test_with_the_limit_unchanged_nothing_is_extended(database, repo, tmp_path):
    db, created = database
    shape = seed(db, created)
    before = dedupe_snapshot(db, shape.id)
    processor = make_processor(db, repo, tmp_path)
    harness = StubHarness()

    row = run_workers(processor, db, shape.id, harness, until=lambda row: row["stage"] != "ranking")

    assert row["stage"] == "applicability" and row["status"] == "stopped", row
    assert harness.of("validation") == []
    assert jobs(db, shape.id, "validation") == []
    assert plan(db, shape.id, "validation")["skipped"] == CANONICAL
    assert len(jobs(db, shape.id, "ranking")) == PLANNED_BATCHES
    ranking_plan = plan(db, shape.id, "ranking")
    assert ranking_plan["skipped"] == (CANONICAL + RANKING_BATCH_SIZE - 1) // RANKING_BATCH_SIZE - PLANNED_BATCHES
    assert "extensions" not in ranking_plan
    assert dedupe_snapshot(db, shape.id) == before


def test_raised_limit_rewinds_validates_everything_and_ranks_each_finding_once(database, repo, tmp_path):
    db, created = database
    shape = seed(db, created)
    before = dedupe_snapshot(db, shape.id)
    # Deploy restarted the engine: the running ranking job is from before this process.
    processor = make_processor(db, repo, tmp_path)
    harness = StubHarness()
    raise_limit(db, shape.id)

    assert processor.process_once({"id": shape.id}, lambda selection: harness)
    row = assessment(db, shape.id)
    assert (row["status"], row["stage"]) == ("running", "validation")
    validation_plan = plan(db, shape.id, "validation")
    assert validation_plan["skipped"] == 0 and validation_plan["planned_findings"] == CANONICAL
    # The interrupted ranking job was requeued, still holding its reservation.
    interrupted = [job for job in jobs(db, shape.id, "ranking") if job["target_key"] == "batch-0004"][0]
    assert interrupted["status"] == "pending"

    row = run_workers(processor, db, shape.id, harness, until=lambda row: row["stage"] != "validation")
    assert row["stage"] == "ranking", row
    validation_done_at = processor.finalized["validation"]
    assert [call for call in harness.of("ranking") if call["at"] < validation_done_at] == [], (
        "a ranking job ran during validation"
    )
    assert_one_validation_job_each(db, shape)
    assert processor.ranked_at_finalize["validation"] == 0, "pre-validation ranks were kept"
    assert set(plan(db, shape.id, "validation")["ranks_reset_finding_ids"]) == shape.ranked_before

    row = run_workers(processor, db, shape.id, harness, until=lambda row: row["stage"] != "ranking")
    assert row["stage"] == "applicability", row

    assert_final_ranking(db, shape)
    assert_each_finding_ranked_by_one_job(db, shape, harness, validation_done_at)
    assert len(harness.of("validation")) == CANONICAL
    assert dedupe_snapshot(db, shape.id) == before
    assert not [job for job in jobs(db, shape.id, "ranking") if job["status"] in ("failed", "pending", "running")]


def test_stop_and_resume_mid_validation_and_mid_ranking(database, repo, tmp_path):
    db, created = database
    shape = seed(db, created)
    processor = make_processor(db, repo, tmp_path)
    harness = StubHarness()
    raise_limit(db, shape.id)

    def validated(count):
        return lambda row: len([j for j in jobs(db, shape.id, "validation") if j["status"] == "completed"]) >= count

    run_workers(processor, db, shape.id, harness, until=validated(CANONICAL // 3))
    set_status(db, shape.id, "stopped")
    # Workers notice the stop between jobs; a resume with the same limit is idempotent.
    for _ in range(3):
        assert not processor.process_once({"id": shape.id}, lambda selection: harness)
    set_status(db, shape.id, "pending")
    planned_before = len(jobs(db, shape.id, "validation"))
    run_workers(processor, db, shape.id, harness, until=validated(2 * CANONICAL // 3))
    assert len(jobs(db, shape.id, "validation")) == planned_before == CANONICAL
    set_status(db, shape.id, "stopped")
    set_status(db, shape.id, "pending")
    run_workers(processor, db, shape.id, harness, until=lambda row: row["stage"] != "validation")
    assert_one_validation_job_each(db, shape)

    def ranked(count):
        return lambda row: len([j for j in jobs(db, shape.id, "ranking") if j["status"] == "completed"]) >= count

    run_workers(processor, db, shape.id, harness, until=ranked(COMPLETED_BATCHES + 4))
    set_status(db, shape.id, "stopped")
    set_status(db, shape.id, "pending")
    run_workers(processor, db, shape.id, harness, until=ranked(COMPLETED_BATCHES + 7))
    set_status(db, shape.id, "stopped")
    set_status(db, shape.id, "pending")
    row = run_workers(processor, db, shape.id, harness, until=lambda row: row["stage"] != "ranking")
    assert row["stage"] == "applicability", row
    assert_final_ranking(db, shape)
    assert len(harness.of("validation")) == CANONICAL
    assert_each_finding_ranked_by_one_job(db, shape, harness, processor.finalized["validation"])


def test_a_pre_rewind_ranking_job_finishing_late_does_not_corrupt_ranks(database, repo, tmp_path):
    """No engine restart: the running ranking job is still running when the limit is raised.

    It finishes after validation is complete and the next ranking batches started, so its
    severities were decided before the findings were validated.
    """

    db, created = database
    shape = seed(db, created, running_started_minutes_ago=0)
    # The engine started before the running job: it is not an orphan.
    processor = make_processor(db, repo, tmp_path, started_at=datetime.now(timezone.utc) - timedelta(hours=1))
    release = threading.Event()
    late_started = threading.Event()

    def gate(stage, prompt):
        if stage == "ranking" and threading.current_thread().name == "late-ranking":
            late_started.set()
            assert release.wait(120)

    harness = StubHarness(gate=gate)
    # The job that was running when the limit was raised: run it on its own thread.
    late = [job for job in jobs(db, shape.id, "ranking") if job["status"] == "running"][0]
    with db.connect() as conn:
        current = PostgresAssessmentStore(db).load_assessment(conn, shape.id)
    late_errors: list[BaseException] = []

    def run_late():
        try:
            processor._execute_job(current, late, lambda selection: harness)
        except BaseException as exc:  # noqa: BLE001
            late_errors.append(exc)

    late_thread = threading.Thread(target=run_late, name="late-ranking", daemon=True)
    late_thread.start()
    assert late_started.wait(30)

    raise_limit(db, shape.id)
    assert processor.process_once({"id": shape.id}, lambda selection: harness)
    assert assessment(db, shape.id)["stage"] == "validation"
    row = run_workers(processor, db, shape.id, harness, until=lambda row: row["stage"] != "validation")
    assert row["stage"] == "ranking", row
    # Ranking has begun again (the first batch runs alone, so it waits for the late job's
    # reservation to clear or for a free batch); let the late job finish now.
    release.set()
    late_thread.join(60)
    assert not late_thread.is_alive() and not late_errors, late_errors
    row = run_workers(processor, db, shape.id, harness, until=lambda row: row["stage"] != "ranking")
    assert row["stage"] == "applicability", row
    assert_final_ranking(db, shape)
    finished = [job for job in jobs(db, shape.id, "ranking") if job["id"] == late["id"]][0]
    assert finished["status"] == "completed"
    assert sorted(finished["output_json"]["stale_targets"]) == sorted(late["target"]["finding_ids"])
    assert [update for update in finished["output_json"]["updates"] if "impact_level" in update] == []


def test_engine_killed_mid_validation_requeues_running_jobs(database, repo, tmp_path):
    db, created = database
    shape = seed(db, created)
    first = make_processor(db, repo, tmp_path)
    hang = threading.Event()

    def gate(stage, prompt):
        if stage == "validation" and threading.current_thread().name.startswith("doomed"):
            hang.wait()  # the process is killed: these calls never return

    harness = StubHarness(gate=gate)
    raise_limit(db, shape.id)
    assert first.process_once({"id": shape.id}, lambda selection: harness)

    doomed = []
    for index in range(WORKERS):
        thread = threading.Thread(
            target=first.process_once,
            args=({"id": shape.id}, lambda selection: harness),
            name=f"doomed-{index}",
            daemon=True,
        )
        thread.start()
        doomed.append(thread)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if len([job for job in jobs(db, shape.id, "validation") if job["status"] == "running"]) == WORKERS:
            break
        time.sleep(0.01)
    running = {job["id"] for job in jobs(db, shape.id, "validation") if job["status"] == "running"}
    assert len(running) == WORKERS

    # A new engine process: its start time is after the stuck jobs started.
    time.sleep(0.01)
    second = make_processor(db, repo, tmp_path)
    second_harness = StubHarness()
    row = run_workers(
        second, db, shape.id, second_harness, until=lambda row: row["stage"] not in ("validation", "ranking")
    )
    assert row["stage"] == "applicability", row
    by_id = {job["id"]: job for job in jobs(db, shape.id, "validation")}
    for job_id in running:
        assert by_id[job_id]["status"] == "completed"
    assert_one_validation_job_each(db, shape)
    assert_final_ranking(db, shape)
    assert len(second_harness.of("validation")) == CANONICAL


def retry_failed_assessment(db, assessment_id):
    """What the API does for failed -> pending (``changeAssessmentStatus``).

    During a refresh round only the round's failed jobs are re-queued.
    """

    with db.connect() as conn:
        row = conn.execute(
            "SELECT stage, configuration FROM public.security_assessments WHERE id = %s FOR UPDATE", (assessment_id,)
        ).fetchone()
        active = active_refresh({"configuration": row["configuration"]})
        conn.execute(
            """
            UPDATE workflows.assessment_jobs
            SET status = 'pending', available_at = now(), error = NULL
            WHERE assessment_id = %s AND stage = %s AND status = 'failed' AND kind <> 'plan'
              AND (error IS NULL OR NOT error LIKE '%%' || %s || '%%')
              AND (%s::text IS NULL OR target->>'refresh' = %s::text)
            """,
            (
                assessment_id,
                row["stage"],
                CYBER_SAFETY_BLOCK_MARKER,
                None if active is None else str(active["round"]),
                None if active is None else str(active["round"]),
            ),
        )
        conn.execute(
            "UPDATE public.security_assessments SET status = 'pending', error = NULL, updated_at = now() WHERE id = %s",
            (assessment_id,),
        )


def test_a_blocked_validation_is_never_sent_again(database, repo, tmp_path):
    db, created = database
    shape = seed(db, created)
    blocked_id = [finding_id for finding_id in shape.canonical if finding_id not in shape.false_positives][70]
    blocked_title = f"Finding {shape.canonical.index(blocked_id)}"
    processor = make_processor(db, repo, tmp_path)
    harness = StubHarness(block_validation_titles=(blocked_title,))
    raise_limit(db, shape.id)

    # Runs until the block fails the assessment (the workers stop on a status that is not active).
    row = run_workers(processor, db, shape.id, harness, until=lambda row: False)
    assert row["status"] == "failed" and CYBER_SAFETY_BLOCK_MARKER in row["error"], row

    for _ in range(2):  # resumed twice: the blocked request is never sent again
        retry_failed_assessment(db, shape.id)
        row = run_workers(
            processor, db, shape.id, harness, until=lambda row: row["stage"] not in ("validation", "ranking")
        )
        assert row["stage"] == "applicability", row
    blocked_jobs = [job for job in jobs(db, shape.id, "validation") if job["target"].get("finding_id") == blocked_id]
    assert len(blocked_jobs) == 1 and blocked_jobs[0]["status"] == "failed"
    assert CYBER_SAFETY_BLOCK_MARKER in blocked_jobs[0]["error"]
    assert harness.blocked_sent == 1
    # Every other canonical finding was validated exactly once.
    validation = jobs(db, shape.id, "validation")
    assert len(validation) == CANONICAL
    assert sorted(job["status"] for job in validation).count("completed") == CANONICAL - 1
    assert len(harness.of("validation")) == CANONICAL
    rows = {row["id"]: row for row in findings(db, shape.id)}
    assert rows[blocked_id]["validation_verdict"] is None
    eligible = [i for i in shape.canonical if i not in shape.false_positives]
    assert sorted(rows[i]["rank"] for i in eligible) == list(range(1, len(eligible) + 1))
    assert all(rows[i]["rank"] is None for i in shape.false_positives)


def test_a_blocked_ranking_request_is_never_sent_again(database, repo, tmp_path):
    db, created = database
    shape = seed(db, created)
    processor = make_processor(db, repo, tmp_path)
    eligible = [i for i in shape.canonical if i not in shape.false_positives]
    poisoned = eligible[100]
    sent_with_poisoned: list[list[int]] = []

    def gate(stage, prompt):
        if stage == "ranking" and poisoned in target_ids_of(prompt):
            sent_with_poisoned.append(target_ids_of(prompt))
            raise HarnessError("blocked", code="cyber_safety_blocked")

    harness = StubHarness(gate=gate)
    raise_limit(db, shape.id)
    run_workers(processor, db, shape.id, harness, until=lambda row: row["stage"] not in ("validation", "ranking"))
    row = assessment(db, shape.id)
    assert row["status"] == "failed" and CYBER_SAFETY_BLOCK_MARKER in row["error"], row
    assert len(sent_with_poisoned) == 1, "a blocked ranking request was retried"
    blocked_targets = set(sent_with_poisoned[0])
    for _ in range(2):
        retry_failed_assessment(db, shape.id)
        row = run_workers(
            processor, db, shape.id, harness, until=lambda row: row["stage"] not in ("validation", "ranking")
        )
        assert row["stage"] == "applicability", row
    assert len(sent_with_poisoned) == 1
    rows = {row["id"]: row for row in findings(db, shape.id)}
    unranked = {i for i in eligible if rows[i]["rank"] is None}
    assert unranked == blocked_targets
    ranked = sorted(rows[i]["rank"] for i in eligible if rows[i]["rank"] is not None)
    assert ranked == list(range(1, len(ranked) + 1))
    ranking_plan = plan(db, shape.id, "ranking")
    assert sorted(ranking_plan["unranked_finding_ids"]) == sorted(blocked_targets)
    assert "cyber-safety" in ranking_plan["note"]
