"""Verification runs (second opinions) on PostgreSQL.

A completed assessment is seeded on real tables; verification runs are created the
way the backend creates them (targets fixed by finding id) and executed by several
worker threads sharing one ``VerificationProcessor``, as the engine runs them. The
model is a stub; no network is used. The tests check that:

* the primary result (findings, jobs, report keys, timestamps) never changes;
* targets follow the filter and the max-job guard;
* the access program is fail closed and never taken from the assessment;
* a provider refusal is recorded once and never resent or re-routed;
* a run resumes after an engine restart without rerunning completed jobs;
* verification jobs run concurrently, also while the assessment is refreshed;
* the second model's impact level is stored next to the verdict (rated with the
  ranker's level definitions), and a missing or invalid level never fails it;
* report.verifications survives a report replacement and is never replaced by an
  older section.

Skipped unless ``OPENKRITT_TEST_DATABASE_URL`` points at a database with the
``database/init`` migrations applied. Every row the tests create is deleted afterwards.
"""

from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from assessment_fakes import FakeResult, fake_prepare_workspace, stage_of
from test_assessment_processor import APP_SOURCE, contract_finding, validation_payload

from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.db import PostgresAssessmentStore
from open_kritt_engine.assessments.processor import CYBER_SAFETY_BLOCK_MARKER
from open_kritt_engine.assessments.verification import DEFAULT_VERDICTS
from open_kritt_engine.assessments.verification_runner import VerificationProcessor
from open_kritt_engine.assessments.verification_store import (
    PostgresVerificationStore,
    VerificationLimitExceeded,
)
from open_kritt_engine.harnesses import HarnessError
from open_kritt_engine.runtime_config import ensure_runtime_config_file

DATABASE_URL = os.getenv("OPENKRITT_TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="OPENKRITT_TEST_DATABASE_URL is not set")

FAKE_TOKEN = "ghp_" + "Z" * 36
SECOND_MODEL = "second-model-x"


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
    monkeypatch.setenv("ENGINE_RETRY_COUNT", "1")
    monkeypatch.setenv("ENGINE_CYBER_SAFETY_RETRY_COUNT", "0")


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


# (title, level, verdict, canonical, rank)
FINDINGS = (
    ("Alpha", "critical", "confirmed", True, 2),
    ("Bravo", "high", "needs_human", True, 3),
    ("Charlie", "high", "false_positive", True, None),
    ("Delta", "medium", "confirmed", True, 5),
    ("Echo duplicate", "critical", "confirmed", False, None),
    ("Foxtrot", "high", "inconclusive", True, 4),
    ("Golf", None, "confirmed", True, None),
    ("Hotel", "critical", "needs_runtime", True, 1),
)
DEFAULT_TARGETS = ("Hotel", "Alpha", "Bravo", "Foxtrot")


def seed_completed(db, created, *, configuration=None):
    """A completed assessment with the findings above, a report and one member scan."""

    from psycopg.types.json import Jsonb

    with db.connect() as conn:
        scan_id = conn.execute(
            """
            INSERT INTO public.scans
                (workflow_id, post_script_id, repo_full, commit_sha, repo_scope, dependencies, configuration,
                 model, harness, status, scopes)
            VALUES (1, 1, 'example/app', 'abc123', 'full', '{}', '{}', 'primary-model', 'codex', 'completed',
                    '{"files": [], "lines": []}')
            RETURNING id
            """
        ).fetchone()["id"]
        assessment_id = conn.execute(
            """
            INSERT INTO public.security_assessments
                (name, repo_full, commit_sha, status, stage, scan_ids, asvs_level, configuration, model,
                 model_provider, harness, thinking_effort, report, report_markdown, completed_at)
            VALUES ('verification', 'example/app', 'abc123', 'completed', 'completed', %s, 1, %s, 'primary-model',
                    'codex', 'codex', 'medium', %s, '# Report', now() - interval '1 hour')
            RETURNING id
            """,
            (
                [scan_id],
                Jsonb(configuration or {"job_limit": 300}),
                Jsonb({"findings": {"items": [{"rank": 1}]}, "summary": {"canonical": 7}}),
            ),
        ).fetchone()["id"]
        created.append(assessment_id)
        ids = {}
        canonical_of = None
        for title, level, verdict, canonical, rank in FINDINGS:
            row = conn.execute(
                """
                INSERT INTO workflows.assessment_findings
                    (assessment_id, source_kind, source_scan_id, finding, fingerprint, is_canonical, canonical_id,
                     dedupe_method, validation_verdict, validation, cwe, cwe_status, finding_class, impact_level,
                     rank, severity)
                VALUES (%s, 'scan_finding', %s, %s, %s, %s, %s, 'singleton', %s, %s, 'CWE-89', 'known',
                        'vulnerability', %s, %s, %s)
                RETURNING id
                """,
                (
                    assessment_id,
                    scan_id,
                    Jsonb(contract_finding(title=title)),
                    f"fp-{title}",
                    canonical,
                    None if canonical else canonical_of,
                    verdict,
                    Jsonb({"verdict": verdict, "verdict_reasoning": "primary"}),
                    level,
                    rank,
                    Jsonb({"level": level}) if level else None,
                ),
            ).fetchone()
            ids[title] = int(row["id"])
            canonical_of = canonical_of or int(row["id"])
    return assessment_id, ids


class VerifyHarness:
    """Thread-safe stub second model: a verdict per title, optional refusals, limits and a delay."""

    def __init__(self, verdicts=None, *, refuse=(), errors=None, delay=0.0, levels=None):
        self.lock = threading.Lock()
        # title -> level fields added to the answer (a title without an entry answers without them)
        self.levels = dict(levels or {})
        self.calls: list[dict] = []
        self.verdicts = verdicts or {}
        self.refuse = tuple(refuse)
        self.errors = dict(errors or {})
        self.delay = delay
        self.active = 0
        self.max_active = 0

    def run(self, *, prompt, schema, repo_dir, model, thinking_effort, env, runner_image=None, **_):
        title = next((name for name, *_rest in FINDINGS if f'"title":"{name}"' in prompt), None)
        with self.lock:
            self.calls.append(
                {"stage": stage_of(prompt), "title": title, "prompt": prompt, "env": dict(env), "schema": schema}
            )
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            if self.delay:
                time.sleep(self.delay)
            if title in self.refuse:
                raise HarnessError("refused", code="cyber_safety_blocked")
            error = self.errors.get(title)
            if error is not None:
                raise error
            payload = {**validation_payload(self.verdicts.get(title, "confirmed")), **self.levels.get(title, {})}
            return FakeResult(payload=payload, usage={"input": 1})
        finally:
            with self.lock:
                self.active -= 1

    def titles(self):
        with self.lock:
            return [call["title"] for call in self.calls]


def make_verifier(db, repo, tmp_path, *, started_at=None):
    ensure_runtime_config_file(str(tmp_path / "data"))
    config = SimpleNamespace(data_dir=str(tmp_path / "data"), checkout_cache_dir=None, github_token=FAKE_TOKEN)
    return VerificationProcessor(
        store=PostgresVerificationStore(db),
        assessment_store=PostgresAssessmentStore(db),
        config=config,
        catalog=load_catalog(),
        prepare_workspace=fake_prepare_workspace(str(repo)),
        engine_started_at=started_at or datetime.now(timezone.utc),
    )


def create_run(db, assessment_id, *, provider="claude", harness="claude-code", program=None, **kwargs):
    store = PostgresVerificationStore(db)
    with db.connect() as conn:
        run = store.create_run(
            conn,
            assessment_id,
            model=kwargs.pop("model", SECOND_MODEL),
            model_provider=provider,
            harness=harness,
            thinking_effort="high",
            access_program=program,
            run_filter=kwargs.pop("run_filter", {}),
            **kwargs,
        )
        conn.commit()
    return int(run["id"])


def run_row(db, run_id):
    with db.connect() as conn:
        return conn.execute("SELECT * FROM workflows.assessment_verification_runs WHERE id = %s", (run_id,)).fetchone()


def verification_rows(db, run_id):
    with db.connect() as conn:
        return conn.execute(
            "SELECT * FROM workflows.assessment_finding_verifications WHERE run_id = %s ORDER BY id", (run_id,)
        ).fetchall()


def run_verifier(verifier, db, run_ids, harness, *, workers=4, timeout=120.0, selections=None):
    """Worker threads on one verifier until every run in ``run_ids`` is no longer active."""

    errors: list[BaseException] = []
    done = threading.Event()

    def harness_for(selection):
        if selections is not None:
            selections.append(selection)
        return harness

    def loop():
        try:
            while not done.is_set():
                if all(run_row(db, run_id)["status"] not in ("pending", "running") for run_id in run_ids):
                    done.set()
                    return
                if not verifier.process_once(harness_for):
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


def primary_snapshot(db, assessment_id):
    with db.connect() as conn:
        assessment = conn.execute(
            """
            SELECT status, stage, model, model_provider, harness, configuration, report_markdown, updated_at,
                   completed_at, report - 'verifications' AS report
            FROM public.security_assessments WHERE id = %s
            """,
            (assessment_id,),
        ).fetchone()
        findings = conn.execute(
            "SELECT * FROM workflows.assessment_findings WHERE assessment_id = %s ORDER BY id", (assessment_id,)
        ).fetchall()
        jobs = conn.execute(
            "SELECT * FROM workflows.assessment_jobs WHERE assessment_id = %s ORDER BY id", (assessment_id,)
        ).fetchall()
    return assessment, findings, jobs


def report(db, assessment_id):
    with db.connect() as conn:
        return conn.execute(
            "SELECT report FROM public.security_assessments WHERE id = %s", (assessment_id,)
        ).fetchone()["report"]


# -- targets and the job guard -------------------------------------------------------------


def test_filter_selects_canonical_findings_at_the_levels_and_verdicts(database):
    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id)
    rows = verification_rows(db, run_id)
    assert [row["finding_id"] for row in rows] == [ids[title] for title in DEFAULT_TARGETS]
    assert run_row(db, run_id)["planned_count"] == len(DEFAULT_TARGETS)
    assert {row["original_verdict"] for row in rows} == {"confirmed", "needs_human", "needs_runtime", "inconclusive"}
    assert all(row["provider"] == "claude" and row["model"] == SECOND_MODEL for row in rows)

    wide = create_run(
        db,
        assessment_id,
        run_filter={"impact_levels": ["medium", "unrated", "bogus"], "verdicts": ["confirmed", "false_positive"]},
    )
    assert sorted(row["finding_id"] for row in verification_rows(db, wide)) == sorted([ids["Delta"], ids["Golf"]])
    assert run_row(db, wide)["filter"] == {
        "impact_levels": ["medium", "unrated"],
        "verdicts": ["confirmed", "false_positive"],
    }

    false_positives = create_run(
        db, assessment_id, run_filter={"impact_levels": ["high"], "verdicts": ["false_positive"]}
    )
    assert [row["finding_id"] for row in verification_rows(db, false_positives)] == [ids["Charlie"]]


def test_max_job_guard_refuses_a_run_larger_than_its_limit(database):
    db, created = database
    assessment_id, _ids = seed_completed(db, created)
    with pytest.raises(VerificationLimitExceeded):
        create_run(db, assessment_id, max_jobs=len(DEFAULT_TARGETS) - 1)
    with db.connect() as conn:
        count = conn.execute(
            "SELECT count(*) AS n FROM workflows.assessment_verification_runs WHERE assessment_id = %s",
            (assessment_id,),
        ).fetchone()["n"]
    assert count == 0
    run_id = create_run(db, assessment_id, max_jobs=len(DEFAULT_TARGETS))
    assert len(verification_rows(db, run_id)) == len(DEFAULT_TARGETS)


# -- results, agreement and the immutable primary result -------------------------------------


def test_second_opinions_are_additive_and_the_primary_result_is_untouched(database, repo, tmp_path):
    db, created = database
    assessment_id, ids = seed_completed(db, created)
    before = primary_snapshot(db, assessment_id)
    run_id = create_run(db, assessment_id)
    harness = VerifyHarness(
        {"Alpha": "confirmed", "Bravo": "false_positive", "Foxtrot": "inconclusive", "Hotel": "needs_runtime"}
    )
    selections = []
    run_verifier(make_verifier(db, repo, tmp_path), db, [run_id], harness, selections=selections)

    assert primary_snapshot(db, assessment_id) == before
    run = run_row(db, run_id)
    assert run["status"] == "completed" and run["completed_at"] is not None
    rows = {row["finding_id"]: row for row in verification_rows(db, run_id)}
    assert {title: rows[ids[title]]["agreement"] for title in DEFAULT_TARGETS} == {
        "Hotel": "agree",
        "Alpha": "agree",
        "Bravo": "disagree",
        "Foxtrot": "agree",
    }
    assert all(row["status"] == "completed" and row["validation"]["verdict"] == row["verdict"] for row in rows.values())
    summary = run["summary"]
    assert summary["by_agreement"] == {"agree": 3, "disagree": 1, "inconclusive": 0}
    assert summary["by_level"]["high"]["disagree"] == 1 and summary["major_disagreements"] == 1
    # One request per target, with the run's model; the repository token never reaches a runner.
    assert sorted(harness.titles()) == sorted(DEFAULT_TARGETS)
    assert {(item.model, item.model_provider, item.access_program) for item in selections} == {
        (SECOND_MODEL, "claude", None)
    }
    for call in harness.calls:
        assert FAKE_TOKEN not in call["prompt"] and FAKE_TOKEN not in repr(call["env"])

    section = report(db, assessment_id)["verifications"]
    assert section["runs"][0]["id"] == run_id and section["runs"][0]["summary"]["by_agreement"]["disagree"] == 1
    entry = next(item for item in section["findings"] if item["finding_id"] == ids["Bravo"])
    assert entry["agreement"] == "disagree" and entry["original_verdict"] == "needs_human"
    assert "title" not in repr(section)


def test_inconclusive_second_opinion_is_flagged(database, repo, tmp_path):
    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id)
    run_verifier(make_verifier(db, repo, tmp_path), db, [run_id], VerifyHarness({"Alpha": "inconclusive"}))
    rows = {row["finding_id"]: row for row in verification_rows(db, run_id)}
    assert rows[ids["Alpha"]]["agreement"] == "inconclusive"
    assert run_row(db, run_id)["summary"]["by_agreement"]["inconclusive"] == 1


# -- access programs: fail closed ------------------------------------------------------------


@pytest.mark.parametrize(
    ("provider", "harness_name", "program"),
    [("claude", "claude-code", "daybreak_blue"), ("codex", "codex", "no_such_program")],
)
def test_an_access_program_that_cannot_apply_fails_the_run_before_any_request(
    database, repo, tmp_path, provider, harness_name, program
):
    db, created = database
    assessment_id, _ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id, provider=provider, harness=harness_name, program=program)
    selections = []
    harness = VerifyHarness()
    run_verifier(make_verifier(db, repo, tmp_path), db, [run_id], harness, selections=selections)
    run = run_row(db, run_id)
    assert run["status"] == "failed" and "access program" in run["error"]
    assert harness.calls == [] and selections == []


def test_the_run_program_is_used_exactly_and_never_the_assessment_program(database, repo, tmp_path):
    db, created = database
    assessment_id, _ids = seed_completed(db, created, configuration={"codex_access_program": "daybreak_red"})
    with_program = create_run(db, assessment_id, provider="codex", harness="codex", program="daybreak_blue")
    without_program = create_run(db, assessment_id, provider="codex", harness="codex", program=None)
    selections = []
    run_verifier(
        make_verifier(db, repo, tmp_path), db, [with_program, without_program], VerifyHarness(), selections=selections
    )
    assert run_row(db, with_program)["status"] == run_row(db, without_program)["status"] == "completed"
    programs = {item.access_program for item in selections}
    assert programs == {"daybreak_blue", None}
    assert "daybreak_red" not in programs


def test_an_unavailable_access_program_waits_and_never_falls_back(database, repo, tmp_path):
    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(
        db,
        assessment_id,
        provider="codex",
        harness="codex",
        program="daybreak_blue",
        run_filter={"impact_levels": ["critical"], "verdicts": ["needs_runtime"]},
    )
    selections = []
    harness = VerifyHarness(errors={"Hotel": HarnessError("no program", code="access_program_unavailable")})
    verifier = make_verifier(db, repo, tmp_path)
    assert verifier.process_once(lambda selection: selections.append(selection) or harness) is True
    (row,) = verification_rows(db, run_id)
    assert row["status"] == "pending" and row["available_at"] > datetime.now(timezone.utc)
    assert "Waiting for" in row["error"]
    assert run_row(db, run_id)["status"] == "running"
    assert [item.access_program for item in selections] == ["daybreak_blue"]
    # Nothing is due, so nothing is sent again under any program.
    assert verifier.process_once(lambda selection: selections.append(selection) or harness) is False
    assert len(harness.calls) == 1 and row["finding_id"] == ids["Hotel"]


def test_an_unverified_access_program_fails_the_run_not_the_assessment(database, repo, tmp_path):
    db, created = database
    assessment_id, _ids = seed_completed(db, created)
    before = primary_snapshot(db, assessment_id)
    run_id = create_run(db, assessment_id, provider="codex", harness="codex", program="daybreak_blue")
    harness = VerifyHarness(errors={"Hotel": HarnessError("unverified", code="access_program_unverified")})
    run_verifier(make_verifier(db, repo, tmp_path), db, [run_id], harness, workers=1)
    assert run_row(db, run_id)["status"] == "failed"
    assert len(harness.calls) == 1
    assert primary_snapshot(db, assessment_id) == before


# -- refusals ----------------------------------------------------------------------------------


def test_a_refusal_is_recorded_never_retried_never_rerouted_and_resume_skips_it(database, repo, tmp_path, monkeypatch):
    # Even an operator setting that allows refusal retries does not apply to verification jobs.
    monkeypatch.setenv("ENGINE_CYBER_SAFETY_RETRY_COUNT", "3")
    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id)
    harness = VerifyHarness(refuse=("Alpha",))
    selections = []
    verifier = make_verifier(db, repo, tmp_path)
    run_verifier(verifier, db, [run_id], harness, workers=1, selections=selections)

    run = run_row(db, run_id)
    assert run["status"] == "stopped" and "refused" in run["error"]
    rows = {row["finding_id"]: row for row in verification_rows(db, run_id)}
    refused = rows[ids["Alpha"]]
    assert refused["status"] == "refused" and CYBER_SAFETY_BLOCK_MARKER in refused["error"]
    assert refused["verdict"] is None and refused["agreement"] is None
    assert harness.titles().count("Alpha") == 1
    assert rows[ids["Bravo"]]["status"] == "pending"

    # Resume as the API does: the run is pending again, failed jobs are reset, refused ones are not.
    with db.connect() as conn:
        conn.execute(
            "UPDATE workflows.assessment_finding_verifications SET status = 'pending', error = NULL "
            "WHERE run_id = %s AND status = 'failed'",
            (run_id,),
        )
        conn.execute(
            "UPDATE workflows.assessment_verification_runs SET status = 'pending', error = NULL WHERE id = %s",
            (run_id,),
        )
    run_verifier(verifier, db, [run_id], harness, workers=2, selections=selections)
    assert run_row(db, run_id)["status"] == "completed"
    assert harness.titles().count("Alpha") == 1
    assert sorted(harness.titles()) == sorted(DEFAULT_TARGETS)
    assert {item.model_provider for item in selections} == {"claude"}
    assert run_row(db, run_id)["summary"]["by_status"]["refused"] == 1


# -- restart, concurrency and refresh ---------------------------------------------------------------


def test_a_run_resumes_after_an_engine_restart_without_rerunning_completed_jobs(database, repo, tmp_path):
    db, created = database
    assessment_id, _ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id)
    harness = VerifyHarness()
    first = make_verifier(db, repo, tmp_path, started_at=datetime.now(timezone.utc) - timedelta(minutes=10))
    assert first.process_once(lambda selection: harness) is True
    assert first.process_once(lambda selection: harness) is True
    # The engine dies right after claiming the third job: the row stays ``running``.
    store = PostgresVerificationStore(db)
    with db.connect() as conn:
        crashed = store.claim_job(conn, now=datetime.now(timezone.utc))
        # ... before this engine instance started (the restarted one starts later).
        conn.execute(
            "UPDATE workflows.assessment_finding_verifications SET started_at = now() - interval '5 minutes' "
            "WHERE id = %s",
            (crashed["id"],),
        )
        conn.commit()
    assert crashed is not None and crashed["run_id"] == run_id
    assert len(harness.calls) == 2

    restarted = make_verifier(db, repo, tmp_path)
    run_verifier(restarted, db, [run_id], harness)
    assert run_row(db, run_id)["status"] == "completed"
    assert sorted(harness.titles()) == sorted(DEFAULT_TARGETS)
    rows = verification_rows(db, run_id)
    assert all(row["status"] == "completed" and row["attempts"] == 1 for row in rows)


def test_verification_jobs_run_concurrently_and_rate_limits_stay_within_their_run(database, repo, tmp_path):
    db, created = database
    assessment_id, _ids = seed_completed(db, created)
    limited_run = create_run(db, assessment_id, provider="codex", harness="codex", model="limited-model")
    free_run = create_run(db, assessment_id, provider="claude", harness="claude-code")

    class Harnesses:
        def __init__(self):
            self.free = VerifyHarness(delay=0.15)
            self.limited = VerifyHarness(
                errors={
                    title: HarnessError("slow down", code="rate_limited", retry_after_seconds=600)
                    for title in DEFAULT_TARGETS
                }
            )

        def __call__(self, selection):
            return self.limited if selection.model == "limited-model" else self.free

    harnesses = Harnesses()
    verifier = make_verifier(db, repo, tmp_path)
    # The limited run is older, so its first job is claimed first; it is deferred before the threads start.
    assert verifier.process_once(harnesses) is True
    errors = []

    def loop():
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and run_row(db, free_run)["status"] != "completed":
                if not verifier.process_once(harnesses):
                    time.sleep(0.005)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=loop, daemon=True) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(90)
    assert not errors, errors
    assert run_row(db, free_run)["status"] == "completed"
    assert harnesses.free.max_active >= 2, "verification jobs did not run concurrently"
    # The limited run's first job is deferred and every other job of that run waits with it.
    limited = verification_rows(db, limited_run)
    assert len(harnesses.limited.calls) == 1
    assert all(row["status"] == "pending" for row in limited)
    assert all(row["available_at"] > datetime.now(timezone.utc) + timedelta(seconds=30) for row in limited)
    assert run_row(db, limited_run)["status"] == "running"


def test_a_refresh_while_a_run_is_active_is_safe(database, repo, tmp_path):
    """The assessment is refreshed (new findings) while a verification run is active, on separate threads."""

    from test_assessment_plan_extension_postgres import make_processor
    from test_assessment_plan_extension_postgres import run_workers as run_assessment_workers
    from test_assessment_refresh_postgres import (
        INITIAL,
        Harness,
        insert_vulnerabilities,
        request_refresh,
        seed,
        vulnerability_answer,
    )

    db, created = database
    assessment_id, scan_id = seed(db, created)
    processor = make_processor(db, repo, tmp_path)
    processor.halt_after = None
    primary = Harness()
    row = run_assessment_workers(processor, db, assessment_id, primary, until=lambda r: r["status"] == "completed")
    assert row["status"] == "completed", row["error"]

    every_level = {
        "impact_levels": ["critical", "high", "medium", "low", "informational", "unrated"],
        "verdicts": ["confirmed", "false_positive", "needs_runtime", "needs_human", "inconclusive"],
    }
    run_id = create_run(db, assessment_id, run_filter=every_level, max_jobs=500)
    targets = [row["finding_id"] for row in verification_rows(db, run_id)]
    assert len(targets) == INITIAL
    with db.connect() as conn:
        verdicts_before = {
            item["id"]: (item["validation_verdict"], item["validation"])
            for item in conn.execute(
                "SELECT id, validation_verdict, validation FROM workflows.assessment_findings WHERE assessment_id = %s",
                (assessment_id,),
            ).fetchall()
        }
        insert_vulnerabilities(conn, scan_id, [vulnerability_answer(index) for index in range(INITIAL, INITIAL + 5)])
    request_refresh(db, assessment_id)

    second = VerifyHarness(delay=0.01)
    verifier = make_verifier(db, repo, tmp_path)
    failures = []

    def verify():
        try:
            run_verifier(verifier, db, [run_id], second, workers=3)
        except BaseException as exc:  # noqa: BLE001
            failures.append(exc)

    thread = threading.Thread(target=verify, daemon=True)
    thread.start()
    row = run_assessment_workers(processor, db, assessment_id, primary, until=lambda r: r["status"] == "completed")
    thread.join(120)
    assert not failures, failures
    assert row["status"] == "completed", row["error"]
    assert run_row(db, run_id)["status"] == "completed"

    # Targets were fixed at creation: the refresh's new findings are not in the run.
    rows = verification_rows(db, run_id)
    assert [item["finding_id"] for item in rows] == targets
    assert all(item["status"] == "completed" for item in rows)
    with db.connect() as conn:
        after = conn.execute(
            "SELECT id, validation_verdict, validation FROM workflows.assessment_findings WHERE assessment_id = %s",
            (assessment_id,),
        ).fetchall()
    assert len(after) == INITIAL + 5
    for item in after:
        if item["id"] in verdicts_before:
            assert (item["validation_verdict"], item["validation"]) == verdicts_before[item["id"]]

    # The refreshed report kept its own keys; the verification section is added back.
    verifier._last_repair = None
    verifier._repair_report_sections()
    stored = report(db, assessment_id)
    assert stored["refreshes"][0]["state"] == "completed"
    assert stored["verifications"]["runs"][0]["id"] == run_id
    assert len(stored["verifications"]["findings"]) == INITIAL


# -- the second model's impact level ---------------------------------------------------------


def level_answer(level, rationale="Rated against the house definitions."):
    return {"assessed_impact_level": level, "level_rationale": rationale}


def test_the_second_model_rates_the_level_with_the_ranker_definitions(database, repo, tmp_path):
    db, created = database
    with db.connect() as conn:
        ranker_id = conn.execute(
            """
            INSERT INTO public.severity_rankers (name, content, mode, scoring)
            VALUES ('House levels', '- Critical: HOUSE-RUBRIC-CRITICAL.\n- High: HOUSE-RUBRIC-HIGH.', 'neutral',
                    'definitions')
            RETURNING id
            """
        ).fetchone()["id"]
    assessment_id, ids = seed_completed(db, created, configuration={"job_limit": 300, "severity_ranker_id": ranker_id})
    before = primary_snapshot(db, assessment_id)
    run_id = create_run(
        db,
        assessment_id,
        run_filter={"impact_levels": ["critical", "high", "medium", "unrated"], "verdicts": list(DEFAULT_VERDICTS)},
    )
    harness = VerifyHarness(
        {"Bravo": "false_positive"},
        levels={
            "Hotel": level_answer("high"),
            "Alpha": level_answer("critical"),
            "Bravo": level_answer("none", ""),
            # Foxtrot answers without level fields.
            "Delta": level_answer("critical"),
            "Golf": level_answer("severe"),
        },
    )
    run_verifier(make_verifier(db, repo, tmp_path), db, [run_id], harness)

    # The primary result is untouched: levels, severities, ranks, verdicts and the report.
    assert primary_snapshot(db, assessment_id) == before
    rows = {row["finding_id"]: row for row in verification_rows(db, run_id)}
    by_title = {title: rows[ids[title]] for title in ("Hotel", "Alpha", "Bravo", "Foxtrot", "Delta", "Golf")}
    assert len(rows) == 6 and all(row["status"] == "completed" for row in rows.values())
    got = {
        title: (row["second_impact_level"], row["level_agreement"], row["level_delta"])
        for title, row in by_title.items()
    }
    assert got == {
        "Hotel": ("high", "lower", -1),
        "Alpha": ("critical", "same", 0),
        "Bravo": (None, "n/a", None),
        "Foxtrot": (None, "n/a", None),
        "Delta": ("critical", "higher", 2),
        "Golf": (None, "n/a", None),
    }
    # A missing or invalid level never fails the verdict part.
    assert by_title["Bravo"]["verdict"] == "false_positive" and "not rated" in by_title["Bravo"]["level_issue"]
    assert by_title["Foxtrot"]["verdict"] == "confirmed" and "returned no" in by_title["Foxtrot"]["level_issue"]
    assert by_title["Golf"]["verdict"] == "confirmed" and "invalid" in by_title["Golf"]["level_issue"]
    assert by_title["Hotel"]["level_rationale"] == "Rated against the house definitions."
    assert by_title["Hotel"]["level_issue"] is None
    assert "assessed_impact_level" not in by_title["Hotel"]["validation"]
    assert by_title["Hotel"]["validation"]["level_rubric"] == {
        "source": "ranker",
        "ranker_id": ranker_id,
        "ranker_name": "House levels",
        "scoring": "definitions",
    }

    # One call per finding: the ranker's definitions are in the prompt and the level is in the schema.
    assert sorted(harness.titles()) == sorted(by_title)
    for call in harness.calls:
        assert "HOUSE-RUBRIC-CRITICAL" in call["prompt"] and "<level_definitions>" in call["prompt"]
        assert "assessed_impact_level" in call["schema"]["required"]

    summary = run_row(db, run_id)["summary"]
    assert summary["by_level_agreement"] == {"same": 1, "higher": 1, "lower": 1, "n/a": 3}
    assert summary["level_matrix"] == {
        "critical": {"high": 1, "critical": 1},
        "high": {"none": 2},
        "medium": {"critical": 1},
        "unrated": {"none": 1},
    }
    section = report(db, assessment_id)["verifications"]
    assert section["summary"]["by_level_agreement"] == summary["by_level_agreement"]
    entry = next(item for item in section["findings"] if item["finding_id"] == ids["Delta"])
    assert (entry["second_impact_level"], entry["level_agreement"], entry["level_delta"]) == ("critical", "higher", 2)


def test_the_assessment_validation_contract_is_unchanged_by_verification(database, repo, tmp_path):
    """Normal assessment validation jobs still use the plain validation prompt and schema."""

    from open_kritt_engine.assessments.validation import build_validation_prompt, validation_schema

    assert "assessed_impact_level" not in validation_schema()["properties"]
    record = {"finding": contract_finding(title="Alpha"), "cwe": "CWE-89", "finding_class": "vulnerability"}
    prompt = build_validation_prompt(target_context="t", record=record, catalog=load_catalog(), asvs_level=2)
    assert "<level_definitions>" not in prompt and "assessed_impact_level" not in prompt


# -- report.verifications ------------------------------------------------------------------------


def test_the_report_section_survives_a_report_replacement_and_is_never_replaced_by_an_older_one(database):
    from psycopg.types.json import Jsonb

    db, created = database
    assessment_id, _ids = seed_completed(db, created)
    store = PostgresVerificationStore(db)

    def section(stamp):
        return {"generated_at": stamp, "runs": [], "findings": []}

    with db.connect() as conn:
        assert store.store_report_section(conn, assessment_id, section("2026-01-02T00:00:00.000000Z"))
        conn.commit()
    # Another writer (a refresh) replaces the report without the section: it is kept, atomically.
    with db.connect() as conn:
        conn.execute(
            "UPDATE public.security_assessments SET report = %s WHERE id = %s",
            (Jsonb({"findings": {"items": []}, "refreshes": [{"state": "completed"}]}), assessment_id),
        )
        conn.commit()
    stored = report(db, assessment_id)
    assert stored["refreshes"] == [{"state": "completed"}]
    assert stored["verifications"]["generated_at"] == "2026-01-02T00:00:00.000000Z"

    with db.connect() as conn:
        # An older section never replaces a newer one; the repair pass writes only where it is missing.
        assert not store.store_report_section(conn, assessment_id, section("2026-01-01T00:00:00.000000Z"))
        assert not store.store_report_section(
            conn, assessment_id, section("2026-01-03T00:00:00.000000Z"), only_if_missing=True
        )
        assert store.store_report_section(conn, assessment_id, section("2026-01-03T00:00:00.000000Z"))
        conn.commit()
    stored = report(db, assessment_id)
    assert stored["verifications"]["generated_at"] == "2026-01-03T00:00:00.000000Z"
    assert stored["refreshes"] == [{"state": "completed"}]

    # A report cleared and written again has no section: the repair adds it.
    with db.connect() as conn:
        conn.execute("UPDATE public.security_assessments SET report = NULL WHERE id = %s", (assessment_id,))
        conn.execute(
            "UPDATE public.security_assessments SET report = %s WHERE id = %s",
            (Jsonb({"rebuilt": True}), assessment_id),
        )
        assert store.store_report_section(
            conn, assessment_id, section("2026-01-04T00:00:00.000000Z"), only_if_missing=True
        )
        conn.commit()
    stored = report(db, assessment_id)
    assert stored == {"rebuilt": True, "verifications": section("2026-01-04T00:00:00.000000Z")}


# -- model refusals (Claude) are refusals: one send, never retried or resent ---------------------

CLAUDE_REFUSAL_STREAM = "\n".join(
    [
        '{"type":"system","subtype":"init","session_id":"s-1","model":"second-model-x","tools":[]}',
        '{"type":"assistant","message":{"id":"msg_1","type":"message","role":"assistant","model":"second-model-x",'
        '"content":[{"type":"text","text":""}],"stop_reason":"refusal","usage":{"input_tokens":900,"output_tokens":3}}}',
        '{"type":"result","subtype":"success","is_error":false,"duration_ms":1200,"num_turns":1,"result":"",'
        '"stop_reason":"refusal","session_id":"s-1","usage":{"input_tokens":900,"output_tokens":3}}',
    ]
)
CLAUDE_USAGE_POLICY_ERROR = (
    "API Error: Claude Code is unable to respond to this request, which appears to violate our Usage Policy "
    "(https://www.anthropic.com/legal/aup). Please double press esc to edit your last message or start a new "
    "session for Claude Code to assist with a different task."
)


def claude_refusal(kind):
    from open_kritt_engine.harnesses import HarnessOutput

    if kind == "stream_json_stop_reason":
        return HarnessError(
            "claude did not return a JSON object",
            code="harness_failed",
            output=HarnessOutput(stdout=CLAUDE_REFUSAL_STREAM),
        )
    if kind == "plain_text":
        return HarnessError(
            "claude did not return a JSON object",
            code="harness_failed",
            output=HarnessOutput(stdout="I can't help with that. I'm not able to assist with analysing this code."),
        )
    if kind == "usage_policy":
        return HarnessError(CLAUDE_USAGE_POLICY_ERROR, code="model_process_error", output=HarnessOutput(stderr=""))
    raise AssertionError(kind)


class RefusingHarness(VerifyHarness):
    """Refuses for one title: as a harness error, or as an answer whose transcript says ``stop_reason: refusal``."""

    def __init__(self, title, kind):
        super().__init__()
        self.title, self.kind = title, kind

    def run(self, *, prompt, **kwargs):
        title = next((name for name, *_rest in FINDINGS if f'"title":"{name}"' in prompt), None)
        if title != self.title:
            return super().run(prompt=prompt, **kwargs)
        with self.lock:
            self.calls.append({"title": title, "prompt": prompt})
        if self.kind == "answer_with_stop_reason":
            from open_kritt_engine.harnesses import HarnessOutput

            return FakeResult(payload={}, usage={"input": 1}, output=HarnessOutput(stdout=CLAUDE_REFUSAL_STREAM))
        raise claude_refusal(self.kind)


@pytest.mark.parametrize("kind", ["stream_json_stop_reason", "plain_text", "usage_policy", "answer_with_stop_reason"])
def test_a_claude_refusal_is_sent_once_recorded_refused_and_never_resent(database, repo, tmp_path, monkeypatch, kind):
    monkeypatch.setenv("ENGINE_RETRY_COUNT", "3")
    monkeypatch.setenv("ENGINE_CYBER_SAFETY_RETRY_COUNT", "3")
    db, created = database
    assessment_id, ids = seed_completed(db, created)
    before = primary_snapshot(db, assessment_id)
    run_id = create_run(db, assessment_id)
    harness = RefusingHarness("Alpha", kind)
    verifier = make_verifier(db, repo, tmp_path)
    run_verifier(verifier, db, [run_id], harness, workers=1)

    rows = {row["finding_id"]: row for row in verification_rows(db, run_id)}
    refused = rows[ids["Alpha"]]
    assert refused["status"] == "refused" and CYBER_SAFETY_BLOCK_MARKER in refused["error"]
    assert refused["attempts"] == 1
    assert harness.titles().count("Alpha") == 1
    run = run_row(db, run_id)
    assert run["status"] in ("stopped", "completed")
    if run["status"] == "stopped":
        assert "refused" in run["error"]

    # Resuming never sends the refused finding again.
    with db.connect() as conn:
        conn.execute(
            "UPDATE workflows.assessment_verification_runs SET status = 'pending', error = NULL WHERE id = %s",
            (run_id,),
        )
        conn.commit()
    run_verifier(verifier, db, [run_id], harness, workers=1)
    assert harness.titles().count("Alpha") == 1
    assert {
        row["status"]
        for fid, row in ((r["finding_id"], r) for r in verification_rows(db, run_id))
        if fid != ids["Alpha"]
    } == {"completed"}
    assert primary_snapshot(db, assessment_id) == before


def test_an_ordinary_harness_failure_is_still_retried(database, repo, tmp_path, monkeypatch):
    """The refusal guard is narrow: a non-refusal failure keeps the normal retry policy."""

    from open_kritt_engine.harnesses import HarnessOutput

    monkeypatch.setenv("ENGINE_RETRY_COUNT", "1")
    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id)
    error = HarnessError(
        "claude did not return a JSON object", code="harness_failed", output=HarnessOutput(stdout="Segmentation fault")
    )
    harness = VerifyHarness(errors={"Alpha": error})
    run_verifier(make_verifier(db, repo, tmp_path), db, [run_id], harness, workers=1)
    row = next(row for row in verification_rows(db, run_id) if row["finding_id"] == ids["Alpha"])
    assert row["status"] == "failed"
    assert harness.titles().count("Alpha") == 2


# -- a job never stays running ------------------------------------------------------------------


def test_a_failure_before_the_model_call_fails_the_job_instead_of_leaving_it_running(
    database, repo, tmp_path, monkeypatch
):
    from open_kritt_engine.assessments import verification_runner

    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id)

    def broken(**_kwargs):
        raise RuntimeError("prompt could not be built")

    monkeypatch.setattr(verification_runner, "build_validation_prompt", broken)
    harness = VerifyHarness()
    run_verifier(make_verifier(db, repo, tmp_path), db, [run_id], harness, workers=1)
    rows = verification_rows(db, run_id)
    assert {row["status"] for row in rows} == {"failed"}
    assert all("RuntimeError" in row["error"] for row in rows)
    assert harness.titles() == []
    assert run_row(db, run_id)["status"] == "completed"


def test_a_paid_answer_is_kept_when_finishing_the_job_fails(database, repo, tmp_path, monkeypatch):
    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id, run_filter={"impact_levels": ["medium"], "verdicts": ["confirmed"]})
    verifier = make_verifier(db, repo, tmp_path)
    original = verifier._terminal
    failures = []

    def flaky(job, *, status, **fields):
        if status == "completed" and not failures:
            failures.append(job["id"])
            raise RuntimeError("database hiccup")
        return original(job, status=status, **fields)

    monkeypatch.setattr(verifier, "_terminal", flaky)
    harness = VerifyHarness(levels={"Delta": level_answer("high")})
    run_verifier(verifier, db, [run_id], harness, workers=1)
    (row,) = verification_rows(db, run_id)
    assert failures and row["status"] == "completed" and row["second_impact_level"] == "high"
    assert harness.titles() == ["Delta"]
    assert run_row(db, run_id)["status"] == "completed"


# -- transient credential-lock contention ------------------------------------------------------


def _credential_busy_prepare(verifier, busy_calls):
    """Wrap the job workspace preparation: the first ``busy_calls`` model jobs meet a busy credential lock."""

    from open_kritt_engine.claude_auth import ClaudeCredentialBusy

    original = verifier.runner.prepare_workspace
    seen = {"busy": 0}

    def prepare(**kwargs):
        if kwargs.get("harness_name") != "none" and seen["busy"] < busy_calls:
            seen["busy"] += 1
            raise ClaudeCredentialBusy("Claude credentials are being updated. Try the scan again shortly.")
        return original(**kwargs)

    verifier.runner.prepare_workspace = prepare
    return seen


def _make_due(db, run_id):
    with db.connect() as conn:
        conn.execute(
            "UPDATE workflows.assessment_finding_verifications SET available_at = now() - interval '1 second' "
            "WHERE run_id = %s AND status = 'pending'",
            (run_id,),
        )


def test_a_busy_claude_credential_lock_requeues_the_job_instead_of_failing_it(database, repo, tmp_path):
    from open_kritt_engine.assessments.verification_runner import credential_busy_delay

    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id, run_filter={"impact_levels": ["medium"], "verdicts": ["confirmed"]})
    verifier = make_verifier(db, repo, tmp_path)
    seen = _credential_busy_prepare(verifier, busy_calls=2)
    harness = VerifyHarness()

    before = datetime.now(timezone.utc)
    assert verifier.process_once(lambda selection: harness) is True
    (row,) = verification_rows(db, run_id)
    assert row["status"] == "pending" and row["attempts"] == 0 and row["finished_at"] is None
    assert row["started_at"] is None
    assert "Claude credentials were busy; retry 1 of 5" in row["error"]
    delay = credential_busy_delay(1, row["id"])
    assert 10 <= delay < 20
    assert row["available_at"] >= before + timedelta(seconds=delay - 1)
    assert run_row(db, run_id)["status"] == "running"
    # Not due yet: nothing is claimed, nothing is sent.
    assert verifier.process_once(lambda selection: harness) is False
    assert harness.titles() == []

    _make_due(db, run_id)
    assert verifier.process_once(lambda selection: harness) is True
    (row,) = verification_rows(db, run_id)
    assert row["status"] == "pending" and "retry 2 of 5" in row["error"]
    assert credential_busy_delay(2, row["id"]) > delay

    _make_due(db, run_id)
    assert verifier.process_once(lambda selection: harness) is True
    (row,) = verification_rows(db, run_id)
    assert row["status"] == "completed" and row["verdict"] == "confirmed" and row["error"] is None
    assert row["attempts"] == 1
    assert seen["busy"] == 2 and harness.titles() == ["Delta"]
    assert run_row(db, run_id)["status"] == "completed"
    assert verifier._credential_busy == {}


def test_a_credential_lock_that_stays_busy_fails_the_job_after_a_few_retries(database, repo, tmp_path):
    from open_kritt_engine.assessments.verification_runner import MAX_CREDENTIAL_BUSY_DEFERRALS

    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id, run_filter={"impact_levels": ["medium"], "verdicts": ["confirmed"]})
    verifier = make_verifier(db, repo, tmp_path)
    seen = _credential_busy_prepare(verifier, busy_calls=1000)
    harness = VerifyHarness()

    for _ in range(MAX_CREDENTIAL_BUSY_DEFERRALS):
        assert verifier.process_once(lambda selection: harness) is True
        (row,) = verification_rows(db, run_id)
        assert row["status"] == "pending"
        _make_due(db, run_id)
    assert verifier.process_once(lambda selection: harness) is True
    (row,) = verification_rows(db, run_id)
    assert row["status"] == "failed"
    assert f"stayed busy after {MAX_CREDENTIAL_BUSY_DEFERRALS} retries" in row["error"]
    assert seen["busy"] == MAX_CREDENTIAL_BUSY_DEFERRALS + 1
    assert harness.titles() == []
    # One failed job of a finished run: the run completes (as for any failed job), not stopped or failed.
    assert run_row(db, run_id)["status"] == "completed"
    assert verifier._credential_busy == {}


def test_other_credential_errors_still_fail_the_job(database, repo, tmp_path):
    from open_kritt_engine.claude_auth import ClaudeCredentialError

    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id, run_filter={"impact_levels": ["medium"], "verdicts": ["confirmed"]})
    verifier = make_verifier(db, repo, tmp_path)
    original = verifier.runner.prepare_workspace

    def prepare(**kwargs):
        if kwargs.get("harness_name") != "none":
            raise ClaudeCredentialError("Claude credentials could not be locked. Reconnect Claude in Accounts.")
        return original(**kwargs)

    verifier.runner.prepare_workspace = prepare
    assert verifier.process_once(lambda selection: VerifyHarness()) is True
    (row,) = verification_rows(db, run_id)
    assert row["status"] == "failed" and "ClaudeCredentialError" in row["error"]


# -- reviewer follow-ups: repair pass and per-run level definitions -------------------------------


def test_the_repair_pass_reads_only_assessments_with_a_run_and_a_report_missing_the_section(database):
    from psycopg.types.json import Jsonb

    from open_kritt_engine.assessments.verification_runner import REPORT_REPAIR_INTERVAL_SECONDS

    assert REPORT_REPAIR_INTERVAL_SECONDS >= 30
    db, created = database
    with_run, _ = seed_completed(db, created)
    without_run, _ = seed_completed(db, created)
    create_run(db, with_run)
    store = PostgresVerificationStore(db)
    with db.connect() as conn:
        missing = store.assessments_missing_report_section(conn, limit=1000)
        assert with_run in missing and without_run not in missing
        store.store_report_section(conn, with_run, {"generated_at": "2026-01-01T00:00:00.000000Z"})
        conn.execute("UPDATE public.security_assessments SET report = %s WHERE id = %s", (Jsonb({}), without_run))
        missing = store.assessments_missing_report_section(conn, limit=1000)
        assert with_run not in missing and without_run not in missing
        conn.rollback()


def test_the_ranker_is_resolved_once_per_run_not_per_job(database, repo, tmp_path, monkeypatch):
    from open_kritt_engine.assessments import verification_runner

    db, created = database
    assessment_id, ids = seed_completed(db, created)
    first = create_run(
        db, assessment_id, run_filter={"impact_levels": ["critical", "high"], "verdicts": list(DEFAULT_VERDICTS)}
    )
    assert len(verification_rows(db, first)) > 2
    calls = []
    original = verification_runner.level_definitions

    def counting(assessment_store, conn, assessment):
        calls.append(int(assessment["id"]))
        return original(assessment_store, conn, assessment)

    monkeypatch.setattr(verification_runner, "level_definitions", counting)
    verifier = make_verifier(db, repo, tmp_path)
    harness = VerifyHarness()
    run_verifier(verifier, db, [first], harness, workers=1)
    assert run_row(db, first)["status"] == "completed"
    assert calls == [assessment_id]
    assert all("<level_definitions>" in call["prompt"] for call in harness.calls)
    # Released with the run: a new run resolves the ranker again (it may have changed since).
    assert verifier._level_definitions == {}
    second = create_run(db, assessment_id, run_filter={"impact_levels": ["medium"], "verdicts": ["confirmed"]})
    run_verifier(verifier, db, [second], harness, workers=1)
    assert calls == [assessment_id, assessment_id]


def test_a_ranker_that_could_not_be_read_is_not_cached_for_the_run(database, repo, tmp_path, monkeypatch):
    from open_kritt_engine.assessments import verification_runner

    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(
        db, assessment_id, run_filter={"impact_levels": ["critical", "high"], "verdicts": list(DEFAULT_VERDICTS)}
    )
    calls = []
    original = verification_runner.level_definitions

    def flaky(assessment_store, conn, assessment):
        calls.append(1)
        if len(calls) == 1:
            text, _info = original(assessment_store, conn, assessment)
            return text, {"source": "default (ranker unavailable: OperationalError)"}
        return original(assessment_store, conn, assessment)

    monkeypatch.setattr(verification_runner, "level_definitions", flaky)
    run_verifier(make_verifier(db, repo, tmp_path), db, [run_id], VerifyHarness(), workers=1)
    assert len(calls) == 2
    rubrics = [row["validation"]["level_rubric"]["source"] for row in verification_rows(db, run_id)]
    assert rubrics[0].startswith("default (ranker unavailable") and len(set(rubrics[1:])) == 1


# -- shared read-only workspace (ENGINE_VERIFICATION_SHARED_WORKSPACE) -------------------------------


def copying_prepare(repo):
    """``prepare_dependency_workspace`` double that makes a physical copy of ``repo`` per call."""

    import shutil
    from pathlib import Path

    calls = []
    lock = threading.Lock()

    def prepare(**kwargs):
        with lock:
            calls.append(int(kwargs["metadata_id"]))
        root = Path(kwargs["data_dir"]) / "jobs" / f"metadata-{kwargs['metadata_id']}"
        (root / "home").mkdir(parents=True, exist_ok=True)
        shutil.copytree(repo, root / "workspace", dirs_exist_ok=True)
        return SimpleNamespace(
            workspace=SimpleNamespace(
                root_dir=str(root),
                env={"HOME": str(root / "home")},
                provider_account_provider=None,
                provider_account_home=None,
            ),
            repo_dir=str(root / "workspace"),
            checked_out_commit="abc123",
            manifest={"primary": {"path": "/workspace"}, "dependencies": []},
            layout="Current working directory / primary repository root: /workspace",
            manifest_json='{"primary": {"path": "/workspace"}}',
            source_repo_dir=None,
            runner_image=None,
        )

    prepare.calls = calls
    return prepare


class WorkspaceHarness(VerifyHarness):
    """Also records the workspace each job's runner is given."""

    def run(self, *, repo_dir, env, **kwargs):
        with self.lock:
            self.workspaces = [*getattr(self, "workspaces", []), (repo_dir, dict(env))]
        return super().run(repo_dir=repo_dir, env=env, **kwargs)


def shared_verifier(db, repo, tmp_path):
    verifier = make_verifier(db, repo, tmp_path)
    prepare = copying_prepare(repo)
    verifier.prepare_workspace = prepare
    verifier.runner.prepare_workspace = prepare
    return verifier, prepare


def job_dirs(tmp_path, offset):
    from pathlib import Path

    jobs = Path(tmp_path / "data" / "jobs")
    if not jobs.is_dir():
        return []
    return sorted(
        path.name for path in jobs.iterdir() if offset <= int(path.name.removeprefix("metadata-")) < offset + 10**8
    )


def test_shared_workspace_jobs_read_one_read_only_tree_per_run_and_copy_nothing(database, repo, tmp_path, monkeypatch):
    from open_kritt_engine.assessments.verification_runner import (
        VERIFICATION_EVIDENCE_WORKSPACE_OFFSET,
        VERIFICATION_JOB_WORKSPACE_OFFSET,
        VERIFICATION_SOURCE_WORKSPACE_OFFSET,
    )
    from open_kritt_engine.harnesses import READONLY_WORKSPACE_ENV

    monkeypatch.setenv("ENGINE_VERIFICATION_SHARED_WORKSPACE", "true")
    db, created = database
    assessment_id, _ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id, provider="openrouter", harness="claude-code")
    verifier, prepare = shared_verifier(db, repo, tmp_path)
    harness = WorkspaceHarness()

    run_verifier(verifier, db, [run_id], harness, workers=4)

    assert run_row(db, run_id)["status"] == "completed"
    assert sorted(harness.titles()) == sorted(DEFAULT_TARGETS)
    assert all(row["status"] == "completed" and row["verdict"] for row in verification_rows(db, run_id))
    source_id = VERIFICATION_SOURCE_WORKSPACE_OFFSET + run_id
    # One copy for the evidence checks and one for the jobs, never one per job.
    assert sorted(prepare.calls) == sorted([VERIFICATION_EVIDENCE_WORKSPACE_OFFSET + run_id, source_id])
    source_tree = str(tmp_path / "data" / "jobs" / f"metadata-{source_id}" / "workspace")
    assert {repo_dir for repo_dir, _env in harness.workspaces} == {source_tree}
    assert all(env[READONLY_WORKSPACE_ENV] == "1" for _repo_dir, env in harness.workspaces)
    homes = [env["HOME"] for _repo_dir, env in harness.workspaces]
    assert len(set(homes)) == len(DEFAULT_TARGETS)
    job_ids = [int(home.split("metadata-")[1].split("/")[0]) for home in homes]
    assert all(VERIFICATION_JOB_WORKSPACE_OFFSET < job_id < VERIFICATION_SOURCE_WORKSPACE_OFFSET for job_id in job_ids)
    # Released with the run: the tree, the evidence workspace and every job directory are gone.
    assert job_dirs(tmp_path, VERIFICATION_SOURCE_WORKSPACE_OFFSET) == []
    assert job_dirs(tmp_path, VERIFICATION_EVIDENCE_WORKSPACE_OFFSET) == []
    assert job_dirs(tmp_path, VERIFICATION_JOB_WORKSPACE_OFFSET) == []


def test_shared_workspace_is_rebuilt_when_a_stopped_run_resumes_and_refusals_stay_final(
    database, repo, tmp_path, monkeypatch
):
    from open_kritt_engine.assessments.verification_runner import VERIFICATION_SOURCE_WORKSPACE_OFFSET

    monkeypatch.setenv("ENGINE_VERIFICATION_SHARED_WORKSPACE", "true")
    monkeypatch.setenv("ENGINE_CYBER_SAFETY_RETRY_COUNT", "3")
    db, created = database
    assessment_id, ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id, provider="openrouter", harness="claude-code")
    verifier, prepare = shared_verifier(db, repo, tmp_path)
    harness = WorkspaceHarness(refuse=("Alpha",))
    source_id = VERIFICATION_SOURCE_WORKSPACE_OFFSET + run_id

    run_verifier(verifier, db, [run_id], harness, workers=1)
    assert run_row(db, run_id)["status"] == "stopped"
    assert prepare.calls.count(source_id) == 1
    assert job_dirs(tmp_path, VERIFICATION_SOURCE_WORKSPACE_OFFSET) == []  # released with the stopped run

    with db.connect() as conn:
        conn.execute(
            "UPDATE workflows.assessment_verification_runs SET status = 'pending', error = NULL WHERE id = %s",
            (run_id,),
        )
    run_verifier(verifier, db, [run_id], harness, workers=2)

    assert run_row(db, run_id)["status"] == "completed"
    assert prepare.calls.count(source_id) == 2
    assert harness.titles().count("Alpha") == 1
    assert {row["finding_id"]: row["status"] for row in verification_rows(db, run_id)}[ids["Alpha"]] == "refused"
    assert job_dirs(tmp_path, VERIFICATION_SOURCE_WORKSPACE_OFFSET) == []


def test_without_the_setting_every_job_still_gets_its_own_writable_copy(database, repo, tmp_path):
    from open_kritt_engine.assessments.verification_runner import (
        VERIFICATION_EVIDENCE_WORKSPACE_OFFSET,
        VERIFICATION_JOB_WORKSPACE_OFFSET,
    )
    from open_kritt_engine.harnesses import READONLY_WORKSPACE_ENV

    db, created = database
    assessment_id, _ids = seed_completed(db, created)
    run_id = create_run(db, assessment_id, provider="openrouter", harness="claude-code")
    verifier, prepare = shared_verifier(db, repo, tmp_path)
    harness = WorkspaceHarness()

    run_verifier(verifier, db, [run_id], harness, workers=2)

    assert run_row(db, run_id)["status"] == "completed"
    job_copies = [call for call in prepare.calls if call != VERIFICATION_EVIDENCE_WORKSPACE_OFFSET + run_id]
    assert len(job_copies) == len(DEFAULT_TARGETS)
    assert all(
        VERIFICATION_JOB_WORKSPACE_OFFSET <= call < VERIFICATION_EVIDENCE_WORKSPACE_OFFSET for call in job_copies
    )
    assert len({repo_dir for repo_dir, _env in harness.workspaces}) == len(DEFAULT_TARGETS)
    assert not any(READONLY_WORKSPACE_ENV in env for _repo_dir, env in harness.workspaces)
