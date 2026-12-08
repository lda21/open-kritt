"""Assessments wait for an eligible account instead of failing (account_pool.py).

Model access denials, refused access programs and exhausted usage defer the job.
Another eligible account takes it at once; without one the assessment waits and is
paused for a decision after ENGINE_ACCOUNT_WAIT_MAX_SECONDS. A cyber-safety block
keeps today's behaviour: never retried, the assessment stops for review.
"""

from datetime import datetime, timedelta, timezone

import pytest
from test_assessment_processor import default_harness, make_processor, make_store, run_until_idle

from open_kritt_engine import account_pool
from open_kritt_engine.account_pool import AccountRequirement
from open_kritt_engine.assessments import processor as processor_module
from open_kritt_engine.assessments.processor import (
    CYBER_SAFETY_BLOCK_MARKER,
    SYSTEMIC_HARNESS_FAILURES,
    _JobRateLimited,
)
from open_kritt_engine.harnesses import ACCOUNT_ACCESS_FAILURES, HarnessError


@pytest.fixture(autouse=True)
def clean_pool(monkeypatch):
    account_pool.POOL.reset()
    monkeypatch.setattr(processor_module, "image_workspace_enabled", lambda **_: False)
    monkeypatch.setenv("ENGINE_RETRY_COUNT", "2")
    monkeypatch.setenv("ENGINE_CYBER_SAFETY_RETRY_COUNT", "0")
    yield
    account_pool.POOL.reset()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text(
        "import os\n\ndef handler(request):\n    return os.system(request.args['cmd'])\n" + "\n" * 20,
        encoding="utf-8",
    )
    return root


def _dedupe_calls(harness):
    return [call for call in harness.calls if call["stage"] == "dedupe"]


def test_account_level_answers_are_no_longer_systemic():
    assert not (ACCOUNT_ACCESS_FAILURES & SYSTEMIC_HARNESS_FAILURES)
    assert "access_program_unverified" in SYSTEMIC_HARNESS_FAILURES, "a run under the wrong program still fails"


@pytest.mark.parametrize(
    "code",
    ["model_access_denied", "access_program_unavailable", "quota_exceeded", "account_unavailable"],
)
def test_account_answer_defers_the_job_and_keeps_the_assessment_running(repo, tmp_path, monkeypatch, code):
    throttles = []
    monkeypatch.setattr(processor_module, "report_throttle", lambda *args, **kwargs: throttles.append(args))
    store = make_store(configuration={"codex_access_program": "daybreak_blue"})
    store.assessments[1].update(model="gpt-6-sol", model_provider="codex", harness="codex")
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["dedupe"] = lambda **_: HarnessError("account", code=code)
    run_until_idle(processor, store, harness)

    assert store.assessments[1]["status"] == "running"
    assert len(_dedupe_calls(harness)) == 1, "never retried inline on the same account"
    job = next(job for job in store.jobs if job["stage"] == "dedupe" and job["kind"] == "model")
    assert job["status"] == "pending"
    assert job["rate_limit_deferrals"] == 1
    assert job["available_at"] > datetime.now(timezone.utc)
    assert "Waiting for an account with daybreak_blue for gpt-6-sol and available usage" in job["error"]
    assert throttles == [], "waiting for an account is not provider throttling"


def test_waiting_past_the_maximum_pauses_the_assessment_for_a_decision(repo, tmp_path):
    store = make_store(configuration={"codex_access_program": "daybreak_blue"})
    processor, _ = make_processor(store, repo, tmp_path)
    first = {"id": 501, "assessment_id": 1, "rate_limit_deferrals": 3}
    store.jobs.append(
        {
            **first,
            "stage": "dedupe",
            "kind": "model",
            "status": "running",
            "target_key": "x",
            "available_at": datetime.now(timezone.utc),
        }
    )
    store.assessments[1]["status"] = "running"
    requirement = AccountRequirement(model="gpt-6-sol", access_program="daybreak_blue")
    account_pool.note_account_wait("codex", requirement)
    exceeded = _JobRateLimited(
        "waiting",
        retry_after_seconds=60,
        provider="codex",
        account_home=None,
        limit_kind="account_unavailable",
        wait_exceeded=True,
        wait_message="Waiting for an account with daybreak_blue for gpt-6-sol and available usage.",
        account_provider="codex",
        account_requirement=requirement,
    )
    processor._defer_job(dict(first), exceeded)

    assessment = store.assessments[1]
    assert assessment["status"] == "stopped", "paused, not failed: resuming continues where it stopped"
    assert assessment["error"].startswith("Paused: Waiting for an account with daybreak_blue")
    job = next(job for job in store.jobs if job["id"] == 501)
    assert job["status"] == "pending", "the job is kept for the resumed run"
    assert job["rate_limit_deferrals"] == 3
    assert not account_pool.POOL.wait_exceeded("codex", requirement), "the resumed run waits afresh"


def test_reroute_retries_soon_on_another_account_without_holding_other_jobs(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    with store.connect() as conn:
        store.insert_jobs(conn, 1, "validation", [{"target_key": f"unit-{index}"} for index in range(2)])
    first, second = [job for job in store.jobs if job["stage"] == "validation"]
    before = second["available_at"]
    rerouted = _JobRateLimited(
        "exhausted",
        retry_after_seconds=0,
        provider="codex",
        account_home=None,
        limit_kind="account_quota_limited",
        reroute=True,
    )
    processor._defer_job(dict(first), rerouted)
    assert first["status"] == "pending"
    assert first["rate_limit_deferrals"] == 0, "a reroute is not a deferral"
    assert first["available_at"] <= datetime.now(timezone.utc) + timedelta(seconds=10)
    assert "continuing on another eligible account" in first["error"]
    assert second["available_at"] == before


def test_cyber_safety_block_keeps_todays_behaviour(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["dedupe"] = lambda **_: HarnessError("blocked", code="cyber_safety_blocked")
    run_until_idle(processor, store, harness)
    assert len(_dedupe_calls(harness)) == 1, "ENGINE_CYBER_SAFETY_RETRY_COUNT=0: never retried"
    job = next(job for job in store.jobs if job["stage"] == "dedupe" and job["kind"] == "model")
    assert job["status"] == "failed"
    assert CYBER_SAFETY_BLOCK_MARKER in job["error"]
    assert "Waiting for an account" not in job["error"]
