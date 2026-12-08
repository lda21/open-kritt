import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from assessment_fakes import FakeHarness, InMemoryAssessmentStore, fake_prepare_workspace

from open_kritt_engine.assessments import processor as processor_module
from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.processor import (
    MAX_RATE_LIMIT_DEFERRALS,
    PLAN_KEY,
    AssessmentProcessor,
    _JobRateLimited,
    assessment_configuration,
    assessment_rate_limit_delay,
    assessment_selection,
    primary_member_scan,
    stage_reserve,
    validation_job_row,
    validation_units,
)
from open_kritt_engine.assessments.ranking import ranking_batches_needed
from open_kritt_engine.assessments.validation import DEFAULT_VERDICT_REASON
from open_kritt_engine.harnesses import HarnessError

APP_SOURCE = """import db

def get_item(request):
    item_id = request.args["id"]
    return db.query("SELECT * FROM items WHERE id = " + item_id)

def health():
    return "ok"
"""


def contract_finding(**overrides):
    finding = {
        "title": "SQL injection in item lookup",
        "summary": "The item id is concatenated into a SQL query.",
        "finding_class": "vulnerability",
        "vulnerability_type": "SQL injection",
        "cwe": "CWE-89",
        "asvs_requirements": [],
        "file_path": "src/app.py",
        "line": 5,
        "evidence_locations": ["src/app.py:5"],
        "explanation": "User input reaches the query string.",
        "attack_scenario": "Send a crafted id.",
        "preconditions": [],
        "assumptions": [],
        "malicious_actor": "anonymous user",
        "malicious_input_example": "1 OR 1=1",
        "trigger_flow": ["src/app.py:4 get_item - reads id", "src/app.py:5 get_item - builds query"],
        "confidence": "high",
        "verification_needed": "none",
        "recommendation": "Use parameterized queries.",
    }
    finding.update(overrides)
    return finding


def location(path, line, snippet):
    return {
        "kind": "location",
        "path": path,
        "line_start": line,
        "line_end": line,
        "snippet": snippet,
        "pattern": "",
        "path_glob": "",
        "expectation": "match",
        "description": "cited code",
    }


def search(pattern, expectation, path_glob="**/*"):
    return {
        "kind": "search",
        "path": "",
        "line_start": 0,
        "line_end": 0,
        "snippet": "",
        "pattern": pattern,
        "path_glob": path_glob,
        "expectation": expectation,
        "description": "search",
    }


def validation_payload(verdict="confirmed", evidence=None, **overrides):
    payload = {
        "_kritt_extractor_helper": True,
        "nature": "vulnerability",
        "verdict": verdict,
        "verdict_reason": DEFAULT_VERDICT_REASON[verdict],
        "verdict_reasoning": "Traced from the request parameter to the query.",
        "intent_source": "not_applicable",
        "intent_question": "Is this intended?" if verdict == "needs_human" else "",
        "reachable": "yes",
        "component_affected": "not_applicable",
        "attacker_control": "the id query parameter",
        "evidence": evidence if evidence is not None else [location("src/app.py", 5, 'db.query("SELECT * FROM items')],
        "finding_class": "vulnerability",
        "cwe": "CWE-89",
        "asvs_requirements": [],
        "summary": "User input is concatenated into SQL.",
        "preconditions": [],
        "assumptions": [],
        "verification_steps": ["Read get_item"],
    }
    payload.update(overrides)
    return payload


def json_after(prompt, marker, end_marker):
    start = prompt.index(marker) + len(marker)
    end = prompt.index(end_marker, start + 1)
    return json.loads(prompt[start:end].strip())


def json_line_after(prompt, marker):
    return json.loads(prompt.split(marker, 1)[1].strip().split("\n", 1)[0])


def ranking_responder(prompt, schema, call_index):
    targets = json_line_after(prompt, "Target findings JSON:")
    return {
        "_kritt_extractor_helper": True,
        "rankings": [
            {
                "id": item["id"],
                "rank": index,
                "impact_level": "high",
                "finding_class": "vulnerability",
                "exploitability": "likely",
                "attack_vector": "network",
                "privileges_required": "none",
                "user_interaction": "none",
                "confidentiality_impact": "high",
                "integrity_impact": "low",
                "availability_impact": "none",
                "preconditions": [],
                "reasoning": "reachable injection",
                "root_bug": "string-built query",
                "summary": "SQL injection",
            }
            for index, item in enumerate(targets, start=1)
        ],
    }


def applicability_responder(prompt, schema, call_index):
    sections = json_after(prompt, "Sections JSON:", "\n\n")
    items = []
    for section in sections:
        if section["section_id"] == "V10.4":
            items.append(
                {
                    "section_id": section["section_id"],
                    "applicability": "not_applicable",
                    "rationale": "No OAuth implementation in the repository.",
                    "evidence": [search(r"(?i)oauth|openid", "no_match")],
                }
            )
        else:
            items.append(
                {"section_id": section["section_id"], "applicability": "applicable", "rationale": "", "evidence": []}
            )
    return {
        "_kritt_extractor_helper": True,
        "technology_profile": {
            "summary": "Small Python service",
            "languages": ["Python"],
            "frameworks": [],
            "interfaces": ["HTTP"],
            "data_stores": ["SQL"],
            "identity_and_sessions": [],
            "deployment": [],
        },
        "sections": items,
    }


def requirements_responder(prompt, schema, call_index):
    requirements = json_after(prompt, "Requirements JSON:", "\n\n")
    items = []
    for requirement in requirements:
        if requirement["id"] == "V2.2.1":
            items.append(
                {
                    "requirement_id": requirement["id"],
                    "status": "pass",
                    "verification_method": "static",
                    "rationale": "health endpoint returns constant",
                    "evidence": [location("src/app.py", 8, 'return "ok"')],
                    "related_finding_ids": [],
                }
            )
        else:
            items.append(
                {
                    "requirement_id": requirement["id"],
                    "status": "not_tested",
                    "verification_method": "runtime",
                    "rationale": "needs a running system",
                    "evidence": [],
                    "related_finding_ids": [],
                }
            )
    return {"_kritt_extractor_helper": True, "requirements": items}


def dedupe_responder(prompt, schema, call_index):
    ids = [item["id"] for item in json_line_after(prompt, "Findings JSON:")]
    return {
        "_kritt_extractor_helper": True,
        "clusters": [{"ids": ids, "reason": "same injection"}],
        "control_gap_groups": [],
        "related": [],
    }


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text(APP_SOURCE)
    (root / "package.json").write_text('{"name": "app"}\n')
    (root / "README.md").write_text("# App\n")
    return root


def make_store(*, configuration=None, asvs_level=1, vulnerabilities=None):
    store = InMemoryAssessmentStore()
    store.scans[11] = {
        "id": 11,
        "status": "completed",
        "repo_full": "example/app",
        "commit_sha": "abc123",
        "dependencies": [],
    }
    store.vulnerabilities[11] = (
        vulnerabilities
        if vulnerabilities is not None
        else [
            {
                "id": 101,
                "scan_id": 11,
                "workflow_id": 7,
                "workflow_name": "coverage",
                "dedupe_is_canonical": True,
                "json_answer": contract_finding(),
            },
            {
                "id": 102,
                "scan_id": 11,
                "workflow_id": 8,
                "workflow_name": "entrypoints",
                "dedupe_is_canonical": None,
                "json_answer": {
                    "explanation": "query built from request input",
                    "file_path": "/workspace/src/app.py",
                    "line": 4,
                    "malicious_input_example": "1;--",
                    "summary": "Injection in get_item",
                    "trigger_flow": "request -> query",
                    "vulnerability_type": "SQL injection",
                    "malicious_actor": "user",
                },
            },
            {
                "id": 103,
                "scan_id": 11,
                "workflow_id": 8,
                "workflow_name": "entrypoints",
                "dedupe_is_canonical": False,
                "json_answer": {"summary": "duplicate inside the member scan"},
            },
        ]
    )
    store.step_answers[11] = [
        {"inventory_unit_id": "u1", "inventory_unit_locations": ["src/app.py:3"]},
        {"unit_id": "u1", "unit_origin": "inventory", "unit_locations": ["src/app.py:3"]},
        {"unit_id": "u2", "unit_origin": "completeness_check", "unit_locations": ["src/app.py:7"]},
    ]
    store.rankers.append({"id": 5, "name": "Neutral application security severity", "content": "levels"})
    store.add_assessment(id=1, scan_ids=[11], asvs_level=asvs_level, configuration=configuration or {})
    return store


def make_processor(store, repo, tmp_path, **kwargs):
    config = SimpleNamespace(data_dir=str(tmp_path / "data"), checkout_cache_dir=None, github_token=None)
    prepare = fake_prepare_workspace(str(repo))
    processor = AssessmentProcessor(
        store=store,
        config=config,
        catalog=load_catalog(),
        prepare_workspace=prepare,
        engine_started_at=datetime.now(timezone.utc) - timedelta(minutes=1),
        audit_enabled=False,
        **kwargs,
    )
    return processor, prepare


def default_harness():
    return FakeHarness(
        responders={
            "dedupe": dedupe_responder,
            "validation": lambda **_: validation_payload(),
            "ranking": ranking_responder,
            "applicability": applicability_responder,
            "requirements": requirements_responder,
        }
    )


def run_until_idle(processor, store, harness, *, limit=500):
    steps = 0
    while steps < limit:
        steps += 1
        if not processor.process_once({"id": 1}, lambda selection: harness):
            return steps
    raise AssertionError("assessment did not settle")


@pytest.fixture(autouse=True)
def no_runtime_overrides(monkeypatch):
    monkeypatch.setattr(processor_module, "image_workspace_enabled", lambda **_: False)
    monkeypatch.setenv("ENGINE_RETRY_COUNT", "2")
    monkeypatch.setenv("ENGINE_CYBER_SAFETY_RETRY_COUNT", "0")


def test_full_assessment_runs_every_stage_and_reports(repo, tmp_path):
    store = make_store()
    processor, prepare = make_processor(store, repo, tmp_path)
    harness = default_harness()

    run_until_idle(processor, store, harness)

    assessment = store.assessments[1]
    assert assessment["status"] == "completed", assessment["error"]
    assert assessment["stage"] == "completed"
    # Collect: canonical and undecided member findings, never non-canonical ones.
    assert sorted(row["source_vulnerability_id"] for row in store.findings) == [101, 102]
    # Dedupe merged the two findings (model-confirmed) and the contract finding is canonical.
    canonical = [row for row in store.findings if row["is_canonical"]]
    assert len(canonical) == 1
    assert {row["dedupe_method"] for row in store.findings} == {"llm"}
    # Validation saw only the claim, never the original explanation or trigger flow.
    validation_calls = [call for call in harness.calls if call["stage"] == "validation"]
    assert len(validation_calls) == 1
    assert "User input reaches the query string." not in validation_calls[0]["prompt"]
    assert "builds query" not in validation_calls[0]["prompt"]
    assert canonical[0]["validation_verdict"] == "confirmed"
    assert canonical[0]["validation"]["verified_evidence_count"] == 1
    assert canonical[0]["rank"] == 1 and canonical[0]["impact_level"] == "high"
    # Requirements: the confirmed CWE-89 finding fails its linked requirements deterministically.
    requirements = {row["requirement_id"]: row for row in store.requirements[1]}
    failing = [row for row in requirements.values() if row["status"] == "fail"]
    assert failing and all(row["decided_by"] == "deterministic" for row in failing)
    assert requirements["V2.2.1"]["status"] == "pass"
    oauth = [row for row in requirements.values() if row["section_id"] == "V10.4"]
    assert oauth and all(row["status"] == "not_applicable" for row in oauth)
    assert any(row["reason"] == "needs_runtime" for row in requirements.values())
    # Report: assurance not established, Markdown rendered.
    report = assessment["report"]
    assert report["assurance"]["established"] is False
    assert "Comprehensive assurance is NOT established" in assessment["report_markdown"]
    assert report["surface"]["available"] is True
    assert report["surface"]["inventory"][0]["units_by_origin"] == {"completeness_check": 1, "inventory": 1}
    # Workspaces: model jobs use the assessment offset; the evidence copy is engine-side only.
    ids = {call["metadata_id"] for call in prepare.calls}
    assert processor_module.EVIDENCE_WORKSPACE_ID_OFFSET + 1 in ids
    assert all(item >= processor_module.ASSESSMENT_WORKSPACE_ID_OFFSET for item in ids)
    evidence_calls = [call for call in prepare.calls if call["harness_name"] == "none"]
    assert evidence_calls and all(call["use_snapshot_image"] is False for call in evidence_calls)


def test_operator_context_reaches_validation_and_ranking(repo, tmp_path):
    store = make_store(
        configuration={
            "deployment_context": "OPERATOR-CONTEXT-MARKER: internal network only",
            "attacker_model": "ATTACKER-MODEL-MARKER: anonymous internet users",
        }
    )
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()

    run_until_idle(processor, store, harness)

    assert store.assessments[1]["status"] == "completed", store.assessments[1]["error"]
    for stage in ("validation", "ranking"):
        calls = [call for call in harness.calls if call["stage"] == stage]
        assert calls and all("OPERATOR-CONTEXT-MARKER" in call["prompt"] for call in calls), stage
    validation_calls = [call for call in harness.calls if call["stage"] == "validation"]
    assert all("ATTACKER-MODEL-MARKER" in call["prompt"] for call in validation_calls)


def test_completed_jobs_are_not_rerun_after_resume(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    # Run until the first validation job completed, then simulate an engine restart.
    for _ in range(200):
        processor.process_once({"id": 1}, lambda selection: harness)
        if any(
            job["stage"] == "validation" and job["kind"] == "model" and job["status"] == "completed"
            for job in store.jobs
        ):
            break
    calls_before = len(harness.calls)
    restarted, _ = make_processor(store, repo, tmp_path)
    run_until_idle(restarted, store, harness)
    assert store.assessments[1]["status"] == "completed"
    validation_calls = [call for call in harness.calls[calls_before:] if call["stage"] == "validation"]
    assert validation_calls == []


def test_orphaned_running_job_is_requeued_after_restart(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    processor.process_once({"id": 1}, lambda selection: harness)  # plan collect
    job = next(job for job in store.jobs if job["kind"] == "deterministic")
    job.update(status="running", started_at=datetime.now(timezone.utc) - timedelta(hours=1))
    run_until_idle(processor, store, harness)
    assert store.assessments[1]["status"] == "completed"


def test_stop_is_honoured_between_jobs_and_resume_continues(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    for _ in range(200):
        processor.process_once({"id": 1}, lambda selection: harness)
        if store.assessments[1]["stage"] == "validation":
            break
    store.assessments[1]["status"] = "stopped"
    calls = len(harness.calls)
    assert processor.process_once({"id": 1}, lambda selection: harness) is False
    assert len(harness.calls) == calls
    store.assessments[1]["status"] = "pending"
    run_until_idle(processor, store, harness)
    assert store.assessments[1]["status"] == "completed"


def test_job_limit_skips_work_and_report_shows_not_assessed(repo, tmp_path):
    store = make_store(configuration={"job_limit": 3})
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    run_until_idle(processor, store, harness)
    assert store.assessments[1]["status"] == "completed"
    model_jobs = [job for job in store.jobs if job["kind"] == "model"]
    assert len(model_jobs) <= 3
    rows = store.requirements[1]
    assert all(row["status"] in ("fail", "not_tested") for row in rows)
    assert any(row["reason"] == "not_assessed" for row in rows)
    notes = store.assessments[1]["report"]["stage_notes"]
    assert notes["requirements"]["skipped_reason"] == "job_limit"


def test_validation_feedback_retry_then_success(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    responses = [
        # First attempt: confirmed but the snippet is not in the file -> feedback retry.
        validation_payload(evidence=[location("src/app.py", 5, "this text is not in the file at all")]),
        validation_payload(),
    ]
    harness = default_harness()
    harness.responders["validation"] = responses
    run_until_idle(processor, store, harness)
    calls = [call for call in harness.calls if call["stage"] == "validation"]
    assert len(calls) == 2
    assert "Previous attempt rejected" in calls[1]["prompt"]
    assert "verdict confirmed requires at least one evidence item" in calls[1]["prompt"]
    canonical = next(row for row in store.findings if row["is_canonical"])
    assert canonical["validation_verdict"] == "confirmed"


def test_unverifiable_confirmation_is_downgraded_on_final_attempt(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    bad = validation_payload(evidence=[location("src/app.py", 5, "this text is not in the file at all")])
    harness = default_harness()
    harness.responders["validation"] = [bad, bad, bad]
    run_until_idle(processor, store, harness)
    canonical = next(row for row in store.findings if row["is_canonical"])
    assert canonical["validation_verdict"] == "inconclusive"
    assert canonical["validation"]["model_verdict"] == "confirmed"
    assert "no verified evidence" in canonical["validation"]["downgrade_reason"]


def test_provider_refusal_is_not_retried(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["validation"] = lambda **_: HarnessError("blocked", code="cyber_safety_blocked")
    run_until_idle(processor, store, harness)
    calls = [call for call in harness.calls if call["stage"] == "validation"]
    assert len(calls) == 1
    job = next(job for job in store.jobs if job["stage"] == "validation" and job["kind"] == "model")
    assert job["status"] == "failed"
    assert "Diagnostic: cyber_safety_blocked" in job["error"]
    canonical = next(row for row in store.findings if row["is_canonical"])
    assert canonical["validation_verdict"] is None
    assert canonical["validation"]["status"] == "failed"
    # The block stops the assessment for review, as it stops a scan.
    assessment = store.assessments[1]
    assert assessment["status"] == "failed"
    assert "stopped for review" in assessment["error"]
    assert assessment["stage"] == "validation"

    # Resuming (the API resets failed jobs except blocked ones) continues
    # without resending the blocked request.
    for row in store.jobs:
        if row["status"] == "failed" and "Diagnostic: cyber_safety_blocked" not in (row["error"] or ""):
            row["status"] = "pending"
    assessment.update(status="pending", error=None)
    run_until_idle(processor, store, harness)
    assert len([call for call in harness.calls if call["stage"] == "validation"]) == 1
    assert job["status"] == "failed"
    assert store.assessments[1]["status"] == "completed"


def test_refusal_retries_follow_cyber_safety_setting(repo, tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_CYBER_SAFETY_RETRY_COUNT", "1")
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["validation"] = lambda **_: HarnessError("blocked", code="cyber_safety_blocked")
    run_until_idle(processor, store, harness)
    assert len([call for call in harness.calls if call["stage"] == "validation"]) == 2
    assert store.assessments[1]["status"] == "failed"


def test_systemic_harness_failure_fails_the_assessment(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["dedupe"] = lambda **_: HarnessError("bad credentials token=abc", code="auth_failed")
    run_until_idle(processor, store, harness)
    assessment = store.assessments[1]
    assert assessment["status"] == "failed"
    assert "auth_failed" in assessment["error"]
    assert "token=abc" not in assessment["error"]


def test_rate_limit_defers_the_job(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["dedupe"] = [HarnessError("slow down", code="rate_limited", retry_after_seconds=5)]
    run_until_idle(processor, store, harness)
    job = next(job for job in store.jobs if job["stage"] == "dedupe" and job["kind"] == "model")
    assert job["status"] == "pending"
    assert job["rate_limit_deferrals"] == 1
    assert job["available_at"] > datetime.now(timezone.utc)
    assert store.assessments[1]["status"] == "running"


def test_rate_limit_backoff_grows_and_caps_by_limit_kind():
    assert assessment_rate_limit_delay(1, 5, "rate_limited") == 60
    assert assessment_rate_limit_delay(3, 0, "rate_limited") == 240
    assert assessment_rate_limit_delay(9, 0, "rate_limited") == 600
    assert assessment_rate_limit_delay(9, 0, "account_quota_limited") == 1800
    # A provider retry-after within the maximum is honoured, a longer one is probed at the cap.
    assert assessment_rate_limit_delay(1, 900, "account_quota_limited") == 900
    assert assessment_rate_limit_delay(1, 6 * 86400, "account_quota_limited") == 1800
    # The deferral cap covers a weekly window at the quota backoff.
    assert MAX_RATE_LIMIT_DEFERRALS * 1800 >= 7 * 86400


def _pending_model_jobs(store, count):
    with store.connect() as conn:
        store.insert_jobs(conn, 1, "validation", [{"target_key": f"unit-{index}"} for index in range(count)])
    return [job for job in store.jobs if job["stage"] == "validation"]


def test_account_rate_limit_holds_every_pending_model_job(repo, tmp_path, monkeypatch):
    monkeypatch.setattr(processor_module, "mark_provider_account_rate_limited", lambda *_: None)
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    first, second, third = _pending_model_jobs(store, 3)
    third["status"] = "completed"
    limited = _JobRateLimited(
        "quota", retry_after_seconds=0, provider="codex", account_home=None, limit_kind="account_quota_limited"
    )
    processor._defer_job(dict(first), limited)
    assert first["rate_limit_deferrals"] == 1
    assert first["available_at"] > datetime.now(timezone.utc)
    assert second["available_at"] == first["available_at"], "other pending jobs wait for the same window"
    assert second["rate_limit_deferrals"] == 0, "only the limited job counts a deferral"
    assert third["available_at"] < first["available_at"], "finished jobs are untouched"


def test_capacity_throttle_defers_only_the_job(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    first, second = _pending_model_jobs(store, 2)
    throttled = _JobRateLimited(
        "busy", retry_after_seconds=0, provider="codex", account_home=None, limit_kind="provider_throttled"
    )
    processor._defer_job(dict(first), throttled)
    assert first["available_at"] > second["available_at"]


def test_unknown_access_program_defers_the_assessment_instead_of_failing_it(repo, tmp_path, monkeypatch):
    marked, throttles = [], []
    monkeypatch.setattr(processor_module, "mark_provider_account_rate_limited", lambda *args: marked.append(args))
    monkeypatch.setattr(processor_module, "report_throttle", lambda *args, **kwargs: throttles.append(args))
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["dedupe"] = [
        HarnessError("catalog unreadable", code="access_program_unknown", retry_after_seconds=60)
    ]
    run_until_idle(processor, store, harness)
    job = next(job for job in store.jobs if job["stage"] == "dedupe" and job["kind"] == "model")
    assert job["status"] == "pending"
    assert job["rate_limit_deferrals"] == 1
    assert job["available_at"] > datetime.now(timezone.utc)
    assert "waiting for the model catalog" in job["error"]
    assert "access_program_unknown" in job["error"]
    assert store.assessments[1]["status"] == "running"
    assert marked == [], "no login is marked rate limited"
    assert throttles == [], "an unreadable catalog is not provider throttling"


def test_unknown_access_program_holds_every_pending_model_job(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    first, second = _pending_model_jobs(store, 2)
    pending = _JobRateLimited(
        "catalog", retry_after_seconds=60, provider="codex", account_home=None, limit_kind="access_program_unknown"
    )
    processor._defer_job(dict(first), pending)
    assert second["available_at"] == first["available_at"]
    assert second["rate_limit_deferrals"] == 0


def test_rate_limit_gives_up_after_the_deferral_cap(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    (job,) = _pending_model_jobs(store, 1)
    job["rate_limit_deferrals"] = MAX_RATE_LIMIT_DEFERRALS
    throttled = _JobRateLimited(
        "busy", retry_after_seconds=0, provider="codex", account_home=None, limit_kind="provider_throttled"
    )
    processor._defer_job(dict(job), throttled)
    assert job["status"] == "failed"
    assert "giving up" in job["error"]


def test_codex_assessment_runs_under_its_access_program(repo, tmp_path):
    store = make_store(configuration={"codex_access_program": "daybreak_blue"})
    store.assessments[1].update(model="gpt-6-sol", model_provider="codex", harness="codex")
    processor, _ = make_processor(store, repo, tmp_path)
    selections = []
    harness = default_harness()

    def harness_for(selection):
        selections.append(selection)
        return harness

    steps = 0
    while processor.process_once({"id": 1}, harness_for):
        steps += 1
        assert steps < 500
    assert store.assessments[1]["status"] == "completed"
    assert selections and {selection.access_program for selection in selections} == {"daybreak_blue"}

    other = {**store.assessments[1], "model_provider": "claude", "harness": "claude-code"}
    assert assessment_selection(other).access_program is None
    standard = {**store.assessments[1], "configuration": {}}
    assert assessment_selection(standard).access_program is None
    unknown = {**store.assessments[1], "configuration": {"codex_access_program": "something_else"}}
    assert assessment_selection(unknown).access_program == "something_else", "unknown values fail closed"


@pytest.mark.parametrize("code", ["access_program_unavailable", "access_program_unverified"])
def test_access_program_failure_fails_the_assessment(repo, tmp_path, code):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["dedupe"] = lambda **_: HarnessError("program", code=code)
    run_until_idle(processor, store, harness)
    assert store.assessments[1]["status"] == "failed"
    assert code in store.assessments[1]["error"]
    assert len([call for call in harness.calls if call["stage"] == "dedupe"]) == 1


def test_missing_member_scan_fails_closed(repo, tmp_path):
    store = make_store()
    del store.scans[11]
    processor, _ = make_processor(store, repo, tmp_path)
    run_until_idle(processor, store, default_harness())
    assert store.assessments[1]["status"] == "failed"
    assert "no longer exist" in store.assessments[1]["error"]


def test_member_scan_on_other_revision_fails_closed(repo, tmp_path):
    store = make_store()
    store.scans[11]["commit_sha"] = "def456"
    processor, _ = make_processor(store, repo, tmp_path)
    run_until_idle(processor, store, default_harness())
    assert store.assessments[1]["status"] == "failed"
    assert "different repository or revision" in store.assessments[1]["error"]


def test_unreadable_evidence_workspace_fails_closed(repo, tmp_path):
    store = make_store()
    processor, prepare = make_processor(store, repo, tmp_path)

    def prepare_or_fail(**kwargs):
        if kwargs["harness_name"] == "none":
            raise RuntimeError("checkout failed")
        return prepare(**kwargs)

    processor.prepare_workspace = prepare_or_fail
    run_until_idle(processor, store, default_harness())
    assert store.assessments[1]["status"] == "completed"
    canonical = next(row for row in store.findings if row["is_canonical"])
    assert canonical["validation_verdict"] == "inconclusive"
    rows = store.requirements[1]
    assert not any(row["status"] in ("pass", "not_applicable") for row in rows)
    assert {row["reason"] for row in rows if row["status"] == "not_tested"} == {"evidence_unverifiable"}
    assert store.assessments[1]["report"]["assurance"]["established"] is False


def test_disabled_stages_skip_model_jobs_but_consolidate(repo, tmp_path):
    store = make_store(
        configuration={"stages": {"dedupe": False, "validation": False, "ranking": False, "requirements": False}}
    )
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    run_until_idle(processor, store, harness)
    assert harness.calls == []
    assert store.assessments[1]["status"] == "completed"
    rows = store.requirements[1]
    assert {row["status"] for row in rows} == {"not_tested"}
    assert {row["reason"] for row in rows} == {"not_assessed"}
    plans = [job for job in store.jobs if job["target_key"] == PLAN_KEY and job["stage"] == "validation"]
    assert plans[0]["output_json"]["disabled"] is True


def test_tool_runs_are_normalized_without_secret_values(repo, tmp_path):
    store = make_store(vulnerabilities=[])
    secret_value = "placeholder-credential-value-0000"
    store.tool_runs.append(
        {
            "id": 900,
            "assessment_id": 1,
            "tool_name": "gitleaks",
            "tool_version": "8.0.0",
            "category": "secrets",
            "input_format": "gitleaks",
            "target_description": None,
            "status": "pending",
            "error": None,
            "finding_count": 0,
            "summary": {},
            "raw": [
                {
                    "RuleID": "generic-api-key",
                    "File": "src/app.py",
                    "StartLine": 2,
                    "EndLine": 2,
                    "Secret": secret_value,
                    "Match": f"key = {secret_value}",
                    "Fingerprint": "src/app.py:generic-api-key:2",
                }
            ],
        }
    )
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    run_until_idle(processor, store, harness)
    assert store.tool_runs[0]["status"] == "normalized"
    assert len(store.findings) == 1
    blob = json.dumps(store.findings) + json.dumps(store.tool_runs[0]["summary"])
    assert secret_value not in blob
    assert all(secret_value not in call["prompt"] for call in harness.calls)
    assert secret_value not in json.dumps(store.assessments[1]["report"])


def component_validation_responder(prompt, schema, call_index):
    single = validation_payload(
        reachable="no", component_affected="yes", finding_class="vulnerable_component", cwe="CWE-1395"
    )
    if "Claims JSON:" not in prompt:
        return single
    claims = json_line_after(prompt, "Claims JSON:")
    fields = {key: value for key, value in single.items() if key != "_kritt_extractor_helper"}
    return {"_kritt_extractor_helper": True, "results": [{"id": claim["id"], **fields} for claim in claims]}


def test_advisories_for_one_component_are_validated_in_one_job(repo, tmp_path):
    fixture = Path(__file__).parent / "fixtures" / "assessments" / "npm-audit-v2.json"
    store = make_store(vulnerabilities=[], configuration={"stages": {"dedupe": False}})
    store.tool_runs.append(
        {
            "id": 902,
            "assessment_id": 1,
            "tool_name": "npm audit",
            "tool_version": "10.8.0",
            "category": "sca",
            "input_format": "npm-audit",
            "target_description": None,
            "status": "pending",
            "error": None,
            "finding_count": 0,
            "summary": {},
            "raw": json.loads(fixture.read_text(encoding="utf-8")),
        }
    )
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["validation"] = component_validation_responder

    run_until_idle(processor, store, harness)

    assert store.assessments[1]["status"] == "completed", store.assessments[1]["error"]
    calls = [call for call in harness.calls if call["stage"] == "validation"]
    assert sorted("Claims JSON:" in call["prompt"] for call in calls) == [False, True]
    grouped = next(call for call in calls if "Claims JSON:" in call["prompt"])
    assert [claim["title"].split(" ")[2] for claim in json_line_after(grouped["prompt"], "Claims JSON:")] == [
        "example-template",
        "example-template",
    ]
    assert len(store.findings) == 3
    assert {row["validation_verdict"] for row in store.findings} == {"confirmed"}
    assert {row["validation"]["component_affected"] for row in store.findings} == {"yes"}
    jobs = [job for job in store.jobs if job["stage"] == "validation" and job["kind"] == "model"]
    assert sorted(job["target_key"].split("-")[0] for job in jobs) == ["component", "finding"]


def test_malformed_tool_run_is_marked_failed_and_assessment_continues(repo, tmp_path):
    store = make_store()
    store.tool_runs.append(
        {
            "id": 901,
            "assessment_id": 1,
            "tool_name": "trivy",
            "tool_version": "0.50",
            "category": "sca",
            "input_format": "trivy",
            "target_description": None,
            "status": "pending",
            "error": None,
            "finding_count": 0,
            "summary": {},
            "raw": {"unexpected": True},
        }
    )
    processor, _ = make_processor(store, repo, tmp_path)
    run_until_idle(processor, store, default_harness())
    assert store.tool_runs[0]["status"] == "failed"
    assert store.assessments[1]["status"] == "completed"


def test_failed_tool_run_error_never_quotes_uploaded_content(repo, tmp_path):
    store = make_store()
    secret = "placeholder-credential-value-0000"
    for run_id, input_format, raw in (
        (902, "gitleaks", {"findings": secret}),
        (903, "semgrep", {"results": secret}),
        (904, "checkov", {"check_type": secret}),
        (905, "dotnet-vulnerable", {"projects": [secret], "version": 1, "parameters": f"--vulnerable {secret}"}),
    ):
        store.tool_runs.append(
            {
                "id": run_id,
                "assessment_id": 1,
                "tool_name": input_format,
                "tool_version": None,
                "category": "secrets" if input_format == "gitleaks" else "other",
                "input_format": input_format,
                "target_description": None,
                "status": "pending",
                "error": None,
                "finding_count": 0,
                "summary": {},
                "raw": raw,
            }
        )
    processor, _ = make_processor(store, repo, tmp_path)
    run_until_idle(processor, store, default_harness())
    statuses = {run["id"]: run["status"] for run in store.tool_runs if run["id"] >= 902}
    assert statuses == {902: "failed", 903: "failed", 904: "failed", 905: "normalized"}
    for run in store.tool_runs:
        assert secret not in json.dumps([run["error"], run["summary"]])
    assert store.assessments[1]["status"] == "completed"


def test_semgrep_tool_run_is_normalized_with_a_stable_fingerprint(repo, tmp_path):
    store = make_store()
    raw = json.loads(
        (Path(__file__).parent / "fixtures" / "assessments" / "tools" / "semgrep.json").read_text(encoding="utf-8")
    )
    store.tool_runs.append(
        {
            "id": 910,
            "assessment_id": 1,
            "tool_name": "semgrep",
            "tool_version": None,
            "category": "sast",
            "input_format": "semgrep",
            "target_description": "/work/monorepo",
            "status": "pending",
            "error": None,
            "finding_count": 0,
            "summary": {},
            "raw": raw,
        }
    )
    processor, _ = make_processor(store, repo, tmp_path)
    run_until_idle(processor, store, default_harness())
    run = store.tool_runs[0]
    assert run["status"] == "normalized" and run["finding_count"] == 3
    rows = [row for row in store.findings if row.get("source_tool_run_id") == 910]
    assert len(rows) == 3 and all(row["fingerprint"] for row in rows)
    assert "placeholder-credential-value-0000" not in json.dumps([rows, run["summary"]], default=str)


def test_configuration_defaults_and_bounds():
    config = assessment_configuration({"configuration": {"job_limit": 999999, "stages": {"ranking": False}}})
    assert config["job_limit"] == processor_module.MAX_JOB_LIMIT
    assert config["stages"] == {"dedupe": True, "validation": True, "ranking": False, "requirements": True}
    assert assessment_configuration({"configuration": None})["job_limit"] == 300


def test_primary_member_scan_prefers_most_dependencies_then_lowest_id():
    scans = [
        {"id": 3, "dependencies": ["a"]},
        {"id": 2, "dependencies": ["a"]},
        {"id": 1, "dependencies": []},
    ]
    assert primary_member_scan(scans)["id"] == 2


def tool_advisory(identifier, component="example-parser", confidence="medium"):
    return {
        "id": identifier,
        "source_kind": "tool_finding",
        "finding_class": "vulnerable_component",
        "finding": {
            "confidence": confidence,
            "file_path": "package.json",
            "original": {"component": component, "ecosystem": "npm"},
        },
    }


def test_validation_units_group_advisories_by_component_in_priority_order():
    scan = {"id": 1, "finding_class": "vulnerability", "finding": {"confidence": "high"}}
    canonical = [
        tool_advisory(2),
        tool_advisory(3, component="other-lib", confidence="high"),
        scan,
        tool_advisory(4),
        tool_advisory(5),
    ]
    units = validation_units(canonical, {}, group_size=2)
    assert [[record["id"] for record in unit] for unit in units] == [[1], [3], [2, 4], [5]]
    assert validation_job_row(units[0]) == {"target_key": "finding-1", "kind": "model", "target": {"finding_id": 1}}
    row = validation_job_row(units[2])
    assert row["target_key"].startswith("component-") and row["target"] == {"finding_ids": [2, 4]}


def test_stage_reserve_keeps_budget_for_requirements():
    toggles = {"dedupe": True, "validation": True, "ranking": True, "requirements": True}
    assert stage_reserve("dedupe", toggles=toggles, section_count=10, canonical_count=120) == 12
    assert stage_reserve("validation", toggles=toggles, section_count=10, canonical_count=120) == 17
    assert stage_reserve("ranking", toggles=toggles, section_count=10, canonical_count=120) == 11
    assert stage_reserve("requirements", toggles=toggles, section_count=10, canonical_count=120) == 0
    off = {**toggles, "requirements": False, "ranking": False}
    assert stage_reserve("validation", toggles=off, section_count=10, canonical_count=120) == 0


@pytest.mark.parametrize("canonical_count", [1, 19, 20, 21, 120, 301])
def test_validation_reserve_covers_every_ranking_batch(canonical_count):
    toggles = {"dedupe": True, "validation": True, "ranking": True, "requirements": False}
    records = [{"id": index, "is_canonical": True, "rank": None} for index in range(1, canonical_count + 1)]
    needed = ranking_batches_needed(records)
    assert needed >= 1
    assert stage_reserve("validation", toggles=toggles, section_count=0, canonical_count=canonical_count) == needed


def test_secret_like_prompt_content_is_not_logged_in_errors(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    leaked = "Zq8XvT2mPk9LrW4nYb6HdJ3s"
    harness.responders["dedupe"] = lambda **_: HarnessError(f"boom {leaked}", code="model_process_error")
    run_until_idle(processor, store, harness)
    job = next(job for job in store.jobs if job["stage"] == "dedupe" and job["kind"] == "model")
    assert job["status"] == "failed"
    assert leaked not in (job["error"] or "")
    assert re.search(r"attempt 1", job["error"])


def evidence_ranking_responder(prompt, schema, call_index):
    targets = json_line_after(prompt, "Target findings JSON:")
    values = dict(part.split(":") for part in "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N".split("/"))
    return {
        "_kritt_extractor_helper": True,
        "rankings": [
            {
                "id": item["id"],
                "rank": index,
                "finding_class": "vulnerability",
                "rated_member_id": item["id"],
                "rated_scenario": "single",
                "chain_finding_ids": [],
                "basis": "cvss",
                "cvss_metrics": [
                    {"metric": key, "value": value, "justification": "from the verified query location"}
                    for key, value in values.items()
                ],
                "cvss_not_applicable": {"category": "", "reason": ""},
                "rubric_level": "",
                "rubric_justification": "",
                "proposed_level": "critical",
                "level_change": {"category": "none", "reason": "", "evidence": []},
                "exploitability": {
                    "attacker_position": "remote_unauthenticated",
                    "privileges_required": "none",
                    "user_interaction": "none",
                    "preconditions": [],
                    "maturity": "likely",
                },
                "confidence": {"level": "high", "basis": "confirmed"},
                "business_risk": {"level": "high", "basis": "invented"},
                "root_bug": "string-built query",
                "summary": "SQL injection",
                "reasoning": "reachable injection",
            }
            for index, item in enumerate(targets, start=1)
        ],
    }


def test_evidence_scoring_ranker_computes_cvss_and_is_kept_for_the_assessment(repo, tmp_path):
    store = make_store()
    store.rankers.append(
        {"id": 6, "name": "Neutral application security severity v2", "content": "rubric", "scoring": "cvss4_evidence"}
    )
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["ranking"] = evidence_ranking_responder

    run_until_idle(processor, store, harness)

    assert store.assessments[1]["status"] == "completed", store.assessments[1]["error"]
    canonical = next(row for row in store.findings if row["is_canonical"])
    severity = canonical["severity"]
    assert severity["ranker_id"] == 6 and severity["ranker_scoring"] == "cvss4_evidence"
    assert severity["technical_severity"]["cvss"]["score"] == 9.3
    assert canonical["impact_level"] == "critical"
    # No deployment context: business risk is unknown, never the model's invention.
    assert severity["business_risk"]["level"] == "unknown"
    ranking_calls = [call for call in harness.calls if call["stage"] == "ranking"]
    assert "No attacker model was configured" in ranking_calls[0]["prompt"]
    # A later batch reuses the ranker of completed batches even if another default appears.
    store.rankers.append({"id": 1, "name": "neutral old", "content": "x", "scoring": "definitions"})
    with store.connect() as conn:
        ranker = processor._resolve_ranker(conn, store.assessments[1], assessment_configuration(store.assessments[1]))
    assert ranker["id"] == 6
