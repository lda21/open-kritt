"""End to end on PostgreSQL: refresh a completed assessment after its member scan was continued.

The member scan is the production shape of test_e2e_scan_continue_accounts_postgres.py: cut by
its job limit, then continued with the backend action so it gains findings. A completed
assessment over it and a second scan is then refreshed with the backend action, while the
entitled login (``A``) runs out of usage mid-validation, the engine is killed mid-validation,
the assessment is stopped and resumed, and a validation request is blocked by the provider.
Every model request is checked to carry login ``A`` (``B`` lacks the access program). The
engine runs for real (several threads); the checkout and the model are stubs.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

import pytest
from assessment_fakes import FakeResult, stage_of
from e2e_candidate_support import MODEL, PROGRAM, backend, run_threads
from test_assessment_parallel_ranking import evidence_responder
from test_assessment_processor import (
    APP_SOURCE,
    applicability_responder,
    json_line_after,
    requirements_responder,
    validation_payload,
)
from test_e2e_scan_continue_accounts_postgres import (  # noqa: F401 - scan_env is a fixture
    canonical_order,
    investigation_finding,
    not_started,
    run_scan,
    scan_env,
    scan_row,
    vulnerabilities,
)

from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.db import PostgresAssessmentStore
from open_kritt_engine.assessments.processor import CYBER_SAFETY_BLOCK_MARKER, AssessmentProcessor
from open_kritt_engine.harnesses import HarnessError

WORKERS = 4
ACTIVE = ("pending", "running")


class AssessmentHarness:
    """Stub model for every assessment stage; validation can hang (engine kill) or be blocked."""

    def __init__(self, dispatches):
        self.dispatches = dispatches
        self.before_call = None
        self.block_titles: set[str] = set()
        self.hang = threading.Event()

    def run(self, *, prompt, schema, repo_dir, model, thinking_effort, env, runner_image=None, **_):
        assert model == MODEL
        stage = stage_of(prompt)
        key = stage
        if stage == "validation":
            key = next((title for title in self.block_titles if f'"title":"{title}"' in prompt), "validation")
        login = self.dispatches.record(f"assessment:{stage}", key, env)
        if self.before_call is not None:
            self.before_call(stage, prompt, login)
        if stage == "validation" and threading.current_thread().name.startswith("doomed"):
            self.hang.wait()  # the engine process is killed while this request runs
            raise HarnessError("killed", code="harness_failed")
        self.dispatches.check(login, key)
        if stage == "validation":
            payload = validation_payload()
        elif stage == "ranking":
            payload = evidence_responder(prompt)
        elif stage == "dedupe":
            # Findings at the same sink (file and line) are one weakness.
            groups: dict[tuple, list[int]] = {}
            for item in json_line_after(prompt, "Findings JSON:"):
                groups.setdefault((item.get("file_path"), item.get("line")), []).append(item["id"])
            payload = {
                "_kritt_extractor_helper": True,
                "clusters": [{"ids": ids, "reason": "same sink"} for ids in groups.values()],
                "control_gap_groups": [],
                "related": [],
            }
        else:
            payload = {
                "applicability": applicability_responder,
                "requirements": requirements_responder,
            }[stage](prompt, schema, 0)
        return FakeResult(payload=payload, usage={"input_tokens": 1, "output_tokens": 1})


@pytest.fixture
def assessment_env(scan_env, tmp_path):  # noqa: F811 - pytest fixture
    from psycopg.types.json import Jsonb

    env = scan_env
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "app.py").write_text(APP_SOURCE)
    with env.db.connect() as conn:
        other_scan = conn.execute(
            """
            INSERT INTO public.scans
                (workflow_id, post_script_id, repo_full, commit_sha, repo_scope, dependencies, configuration,
                 model, model_provider, harness, status, scopes)
            VALUES (1, 987654321, 'example/app', 'abc123', 'full', '{}', '{}', %s, 'codex', 'codex', 'completed',
                    '{"files": [], "lines": []}')
            RETURNING id
            """,
            (MODEL,),
        ).fetchone()["id"]
        # E4-T1 and E4-T2 are reported by the continued scan later: exact duplicates of these.
        for key in ("E4-T1", "E4-T2", "E6-T1", "E7-T2"):
            conn.execute(
                """
                INSERT INTO workflows.vulnerabilities
                    (scan_id, workflow_id, scan_metadata_id, prev_id, json_answer, dedupe_is_canonical, bounty_rank)
                VALUES (%s, 1, 0, 0, %s, true, %s)
                """,
                (other_scan, Jsonb(investigation_finding(key)), int(key[1]) + int(key[-1])),
            )
        ranker_id = conn.execute(
            """
            INSERT INTO public.severity_rankers (name, content, mode, scoring)
            VALUES ('Neutral e2e candidate', 'rubric', 'neutral', 'cvss4_evidence') RETURNING id
            """
        ).fetchone()["id"]
    env.other_scan = other_scan
    env.ranker_id = ranker_id
    env.repo = repo
    env.assessment_harness = AssessmentHarness(env.dispatches)
    env.assessment_ids = []
    yield env
    with env.db.connect() as conn:
        for assessment_id in env.assessment_ids:
            conn.execute("DELETE FROM public.security_assessments WHERE id = %s", (assessment_id,))
        conn.execute("DELETE FROM workflows.vulnerabilities WHERE scan_id = %s", (other_scan,))
        conn.execute("DELETE FROM public.scans WHERE id = %s", (other_scan,))
        conn.execute("DELETE FROM public.severity_rankers WHERE id = %s", (ranker_id,))


def create_assessment(env, *, job_limit=400):
    from psycopg.types.json import Jsonb

    configuration = {"job_limit": job_limit, "severity_ranker_id": env.ranker_id, "codex_access_program": PROGRAM}
    with env.db.connect() as conn:
        assessment_id = conn.execute(
            """
            INSERT INTO public.security_assessments
                (name, repo_full, commit_sha, status, stage, scan_ids, asvs_level, configuration, model,
                 model_provider, harness, thinking_effort)
            VALUES ('candidate e2e', 'example/app', 'abc123', 'pending', 'collect', %s, 1, %s, %s, 'codex',
                    'codex', 'medium')
            RETURNING id
            """,
            ([env.scan_id, env.other_scan], Jsonb(configuration), MODEL),
        ).fetchone()["id"]
    env.assessment_ids.append(assessment_id)
    return assessment_id


def make_processor(env, *, started_at=None):
    from e2e_candidate_support import real_prepare_workspace

    from open_kritt_engine.assessments import processor as processor_module

    processor_module.image_workspace_enabled = lambda **_: False
    from types import SimpleNamespace

    config = SimpleNamespace(data_dir=env.accounts.data_dir, checkout_cache_dir=None, github_token=None)
    return AssessmentProcessor(
        store=PostgresAssessmentStore(env.db),
        config=config,
        catalog=load_catalog(),
        prepare_workspace=real_prepare_workspace(str(env.repo)),
        engine_started_at=started_at or datetime.now(timezone.utc),
    )


def row_of(env, assessment_id):
    with env.db.connect() as conn:
        return conn.execute("SELECT * FROM public.security_assessments WHERE id = %s", (assessment_id,)).fetchone()


def findings(env, assessment_id):
    with env.db.connect() as conn:
        return conn.execute(
            "SELECT * FROM workflows.assessment_findings WHERE assessment_id = %s ORDER BY id", (assessment_id,)
        ).fetchall()


def jobs(env, assessment_id, stage=None, kind="model"):
    with env.db.connect() as conn:
        return conn.execute(
            """
            SELECT * FROM workflows.assessment_jobs
            WHERE assessment_id = %s AND (%s::text IS NULL OR stage = %s) AND (%s::text IS NULL OR kind = %s)
            ORDER BY id
            """,
            (assessment_id, stage, stage, kind, kind),
        ).fetchall()


def requirements(env, assessment_id):
    with env.db.connect() as conn:
        return {
            row["requirement_id"]: (row["status"], list(row["finding_ids"]), row["decided_by"])
            for row in conn.execute(
                "SELECT * FROM workflows.assessment_requirements WHERE assessment_id = %s", (assessment_id,)
            ).fetchall()
        }


def run_assessment(env, processor, assessment_id, *, until=None, workers=WORKERS, timeout=120.0):
    harness = env.assessment_harness

    def done():
        row = row_of(env, assessment_id)
        return (until or (lambda row: row["status"] not in ACTIVE))(row)

    def step(_worker_id):
        return processor.process_once({"id": assessment_id}, lambda _selection: harness)

    try:
        run_threads(step, until=done, workers=workers, timeout=timeout)
    except AssertionError:
        row = row_of(env, assessment_id)
        stuck = [
            (job["stage"], job["target_key"], job["status"], str(job["available_at"]), (job["error"] or "")[:80])
            for job in jobs(env, assessment_id, kind=None)
            if job["status"] not in ("completed", "skipped")
        ]
        raise AssertionError(f"assessment {row['status']}/{row['stage']} {row['error']}; open jobs {stuck}") from None
    return row_of(env, assessment_id)


def run_to_end(env, processor, assessment_id):
    """Run until the assessment is no longer active; deferred jobs are made due as time would."""

    for _ in range(20):
        row = run_assessment(env, processor, assessment_id, until=idle_waiting(env, assessment_id))
        if row["status"] not in ACTIVE:
            return row
        release_jobs(env, assessment_id)
    raise AssertionError("the assessment kept waiting")


def release_jobs(env, assessment_id):
    """Time passes: deferred jobs are due again."""

    with env.db.connect() as conn:
        conn.execute(
            "UPDATE workflows.assessment_jobs SET available_at = now() WHERE assessment_id = %s AND status = 'pending'",
            (assessment_id,),
        )


def idle_waiting(env, assessment_id):
    def check(row):
        if row["status"] not in ACTIVE:
            return True
        with env.db.connect() as conn:
            counts = conn.execute(
                """
                SELECT count(*) FILTER (WHERE status = 'running') AS running,
                       count(*) FILTER (WHERE status = 'pending' AND available_at <= now()) AS due,
                       count(*) FILTER (WHERE status = 'pending' AND error LIKE 'Waiting for%%') AS waiting
                FROM workflows.assessment_jobs WHERE assessment_id = %s AND kind = 'model'
                """,
                (assessment_id,),
            ).fetchone()
        return counts["running"] == 0 and counts["due"] == 0 and counts["waiting"] > 0

    return check


def finding_snapshot(rows):
    return {
        row["id"]: (
            row["is_canonical"],
            row["canonical_id"],
            row["cluster_id"],
            row["validation_verdict"],
            str(row["validation"]),
            row["cwe"],
        )
        for row in rows
    }


def rank_order(rows):
    ranked = sorted((row for row in rows if row["rank"] is not None), key=lambda row: row["rank"])
    assert [row["rank"] for row in ranked] == list(range(1, len(ranked) + 1)), "ranks are 1..N without gaps"
    return [row["id"] for row in ranked]


def test_refresh_after_continuation_with_account_waits_kill_and_block(assessment_env):
    env = assessment_env
    dispatches = env.dispatches

    # A scan cut by its job limit, and a completed assessment over it and a second scan.
    row = run_scan(env)
    assert row["status"] == "completed" and not_started(row)
    assessment_id = create_assessment(env)
    processor = make_processor(env)
    arow = run_assessment(env, processor, assessment_id)
    assert arow["status"] == "completed", arow["error"]
    assert dispatches.logins() == {"A"}
    before = finding_snapshot(findings(env, assessment_id))
    order_before = rank_order(findings(env, assessment_id))
    requirements_before = requirements(env, assessment_id)
    jobs_before = {
        job["id"]: (job["status"], job["output_json"])
        for job in jobs(env, assessment_id, kind=None)
        if job["kind"] != "plan"
    }
    validations_before = dispatches.count("assessment:validation")
    nothing_new = backend("refresh-availability", assessment_id)
    assert nothing_new["ok"] and nothing_new["result"]["available"] is False

    # The member scan is continued and gains findings.
    accepted = backend("continue-scan", env.scan_id, 17)
    assert accepted["ok"] and accepted["result"]["kind"] == "ok", accepted
    row = run_scan(env)
    assert row["status"] == "completed", row["reasoning"]
    gained = backend("refresh-availability", assessment_id)
    assert gained["ok"] and gained["result"]["available"] is True, gained
    new_count = gained["result"]["newFindings"]
    assert new_count > 0

    # Refresh (real backend action). Validation: the engine is killed while some requests
    # run, login A then runs out of usage, one request is blocked by the provider.
    refreshed = backend("refresh-assessment", assessment_id)
    assert refreshed["ok"] and refreshed["result"]["kind"] == "ok", refreshed
    harness = env.assessment_harness
    doomed_started = threading.Event()

    # Workers named "doomed" hang inside their validation request: the killed engine.
    def doomed_step(_worker_id):
        # Loops until it is stuck inside a validation request.
        while not doomed_started.is_set():
            if not processor.process_once({"id": assessment_id}, lambda _selection: harness):
                time.sleep(0.005)

    doomed = []
    for index in range(1):
        thread = threading.Thread(target=doomed_step, args=(index,), name=f"doomed-{index}", daemon=True)
        thread.start()
        doomed.append(thread)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        running = [job for job in jobs(env, assessment_id, "validation") if job["status"] == "running"]
        if running:
            break
        time.sleep(0.01)
    hung = {job["id"] for job in jobs(env, assessment_id, "validation") if job["status"] == "running"}
    assert hung, "the killed engine left validation jobs running"
    doomed_started.set()

    # A new engine process starts; the first validation it sends succeeds, then A is exhausted.
    time.sleep(0.01)
    second = make_processor(env)
    validated = {"count": 0}

    def exhaust_after_first(stage, prompt, login):
        if stage == "validation":
            validated["count"] += 1
            if validated["count"] == 2:
                dispatches.exhausted.add("A")

    harness.before_call = exhaust_after_first
    arow = run_assessment(env, second, assessment_id, until=idle_waiting(env, assessment_id))
    assert arow["status"] == "running", (arow["status"], arow["error"])
    waiting = [job for job in jobs(env, assessment_id, "validation") if (job["error"] or "").startswith("Waiting")]
    assert waiting, "jobs wait for an eligible account"
    assert all(job["status"] == "pending" for job in waiting), "waiting jobs are not failed"
    assert all("daybreak_blue" in job["error"] for job in waiting)
    assert not [job for job in jobs(env, assessment_id, "validation") if job["status"] == "failed"]
    assert dispatches.logins() == {"A"}

    # Stop and resume while waiting (idempotent: resuming twice changes nothing more).
    with env.db.connect() as conn:
        conn.execute("UPDATE public.security_assessments SET status = 'stopped' WHERE id = %s", (assessment_id,))
    for _ in range(2):
        resumed = backend("resume-assessment", assessment_id)
        assert resumed["ok"] and resumed["result"]["kind"] == "ok", resumed

    # Max wait exceeded: the assessment is paused (stopped with the reason), not failed.
    env.accounts.set_runtime(ENGINE_ACCOUNT_WAIT_MAX_SECONDS="120")
    env.accounts.clock.advance(30)
    release_jobs(env, assessment_id)
    run_assessment(env, second, assessment_id, until=idle_waiting(env, assessment_id))
    env.accounts.clock.advance(121)
    release_jobs(env, assessment_id)
    arow = run_assessment(env, second, assessment_id)
    assert arow["status"] == "stopped", (arow["status"], arow["error"])
    assert "ENGINE_ACCOUNT_WAIT_MAX_SECONDS" in arow["error"]
    assert not [job for job in jobs(env, assessment_id, "validation") if job["status"] == "failed"]

    # Usage returns (cooldown over, probe succeeds); one new finding is blocked by the provider.
    dispatches.exhausted.clear()
    harness.before_call = None
    pending_titles = []
    with env.db.connect() as conn:
        for job in jobs(env, assessment_id, "validation"):
            if job["status"] == "pending" and job["target_key"].startswith("refresh-1:"):
                for finding_id in (job["target"] or {}).get("finding_ids") or [job["target"].get("finding_id")]:
                    if finding_id is not None:
                        title = conn.execute(
                            "SELECT finding->>'title' AS t FROM workflows.assessment_findings WHERE id = %s",
                            (finding_id,),
                        ).fetchone()["t"]
                        pending_titles.append(title)
    assert pending_titles
    harness.block_titles.add(pending_titles[0])
    dispatches.blocked.add(pending_titles[0])
    env.accounts.clock.advance(61)
    resumed = backend("resume-assessment", assessment_id)
    assert resumed["ok"] and resumed["result"]["kind"] == "ok", resumed
    arow = run_to_end(env, second, assessment_id)
    if arow["status"] == "failed":
        # A blocked validation fails the stage; the operator retries and the block is not resent.
        assert CYBER_SAFETY_BLOCK_MARKER in (arow["error"] or "") or "cybersecurity" in (arow["error"] or "")
        resumed = backend("resume-assessment", assessment_id)
        assert resumed["ok"] and resumed["result"]["kind"] == "ok", resumed
        arow = run_to_end(env, second, assessment_id)
    assert arow["status"] == "completed", (arow["status"], arow["error"])
    assert dispatches.logins() == {"A"}
    assert dispatches.blocked_sent == {pending_titles[0]: 1}, "the blocked request was sent exactly once"
    assert arow["configuration"]["refreshes"][0]["state"] == "completed"

    # Nothing decided before the refresh changed.
    after_rows = findings(env, assessment_id)
    after = finding_snapshot(after_rows)
    for finding_id, values in before.items():
        assert after[finding_id] == values, f"finding {finding_id} changed"
    for job_id, values in jobs_before.items():
        job = next(job for job in jobs(env, assessment_id, kind=None) if job["id"] == job_id)
        assert (job["status"], job["output_json"]) == values, f"job {job_id} changed"
    new_rows = [row for row in after_rows if row["id"] not in before]
    assert len(new_rows) == new_count
    attached = [row for row in new_rows if row["is_canonical"] is False]
    new_canonical = [row for row in new_rows if row["is_canonical"] is True]
    assert attached and new_canonical, "the shape has both new duplicates and new canonical findings"
    for row in attached:
        assert before.get(row["canonical_id"], (None,))[0] is True or row["canonical_id"] in {
            item["id"] for item in new_canonical
        }
        assert row["validation_verdict"] is None, "a new duplicate is not validated"
    validated_ids = set()
    for job in jobs(env, assessment_id, "validation"):
        if job["target_key"].startswith("refresh-1:") and job["status"] == "completed":
            validated_ids.update((job["target"] or {}).get("finding_ids") or [job["target"].get("finding_id")])
    assert validated_ids <= {row["id"] for row in new_canonical}, "only new canonical findings were validated"
    order = rank_order(after_rows)
    assert [item for item in order if item in set(order_before)] == order_before, "earlier order kept"
    requirements_after = requirements(env, assessment_id)
    refresh_sections = {
        job["target"]["section_id"]
        for job in jobs(env, assessment_id, "requirements")
        if job["target_key"].startswith("refresh-1:")
    }
    for requirement_id, values in requirements_before.items():
        section = requirement_id.rsplit(".", 1)[0]
        if section not in refresh_sections:
            assert requirements_after[requirement_id] == values, requirement_id
    assert refresh_sections, "the sections the new findings map to were re-assessed"
    with env.db.connect() as conn:
        report = conn.execute(
            "SELECT report, report_markdown FROM public.security_assessments WHERE id = %s", (assessment_id,)
        ).fetchone()
    assert report["report"]["refreshes"][0]["state"] == "completed"
    assert "## Refresh history" in report["report_markdown"]
    blocked_jobs = [
        job for job in jobs(env, assessment_id, "validation") if CYBER_SAFETY_BLOCK_MARKER in (job["error"] or "")
    ]
    assert len(blocked_jobs) == 1

    # A second refresh right away has nothing to do and is refused (no-op).
    validations = dispatches.count("assessment:validation")
    again = backend("refresh-assessment", assessment_id)
    assert again["ok"] and again["result"]["kind"] == "conflict", again
    assert row_of(env, assessment_id)["status"] == "completed"
    assert dispatches.count("assessment:validation") == validations
    assert validations > validations_before

    # Continue the scan once more, then refresh with a job limit that is too small: every
    # finding, block and section left out is listed by id in the plan and the report.
    accepted = backend("continue-scan", env.scan_id, 40)
    assert accepted["ok"] and accepted["result"]["kind"] == "ok", accepted
    row = run_scan(env)
    assert row["status"] == "completed", row["reasoning"]
    gained = backend("refresh-availability", assessment_id)
    assert gained["ok"] and gained["result"]["available"], gained
    model_jobs = gained["result"]["modelJobs"]
    small = backend("refresh-assessment", assessment_id, model_jobs + 1)
    assert small["ok"] and small["result"]["kind"] == "ok", small
    arow = run_to_end(env, second, assessment_id)
    assert arow["status"] == "completed", arow["error"]
    with env.db.connect() as conn:
        report = conn.execute(
            "SELECT report FROM public.security_assessments WHERE id = %s", (assessment_id,)
        ).fetchone()["report"]
    stages = report["refreshes"][1]["stages"]
    skipped_ids = (
        stages.get("dedupe", {}).get("not_compared_finding_ids", [])
        + stages.get("validation", {}).get("skipped_finding_ids", [])
        + stages.get("ranking", {}).get("unranked_finding_ids", [])
        + stages.get("requirements", {}).get("skipped_section_ids", [])
    )
    assert skipped_ids, stages
    total_model = len(jobs(env, assessment_id))
    assert total_model <= model_jobs + 1, "the refresh stayed within its job limit"
    rank_order(findings(env, assessment_id))  # ranks stay 1..N after the limited refresh
    assert dispatches.logins() == {"A"}
