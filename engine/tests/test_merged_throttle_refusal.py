"""Integration across the merged worker code: unit give-up (repo readiness) and throttle signals
(adaptive concurrency).

* A provider safety or policy refusal is a failure: it is never reported as a throttle, never
  retried, and the unit is recorded as refused while the scan carries on.
* A rate-limit event is a throttle: it is reported to the concurrency controllers, the unit is
  left ``interrupted`` (re-run when the scan resumes, never recorded as failed or given up) and
  the scan is deferred rather than failed.
* With ``ENGINE_CONCURRENCY_MODE`` unset the controllers are fixed and never refuse a unit.
"""

from types import SimpleNamespace

import pytest
from test_assessment_processor import (  # noqa: F401 - the autouse fixture applies by import
    default_harness,
    make_processor,
    make_store,
    no_runtime_overrides,
    run_until_idle,
)
from test_job_audit import VALID, ScriptedHarness, StepDb, scan_row
from test_unit_outcomes import step

from open_kritt_engine import harnesses as harnesses_module
from open_kritt_engine import worker as worker_module
from open_kritt_engine.adaptive_concurrency import ConcurrencyController, concurrency_mode, load_adaptive_settings
from open_kritt_engine.assessments import processor as processor_module
from open_kritt_engine.harnesses import CodexHarness, HarnessError
from open_kritt_engine.models import Job, State
from open_kritt_engine.unit_outcomes import UNIT_FAILED_PHASE, UNIT_REFUSED_PHASE
from open_kritt_engine.worker import Worker


@pytest.fixture
def runtime_config(monkeypatch, tmp_path):
    path = tmp_path / "engine-runtime.env"
    path.write_text("ENGINE_RETRY_COUNT=2\nENGINE_CYBER_SAFETY_RETRY_COUNT=0\n", encoding="utf-8")
    monkeypatch.setenv("ENGINE_RUNTIME_CONFIG_PATH", str(path))
    monkeypatch.delenv("ENGINE_CONCURRENCY_MODE", raising=False)


class ScanDb(StepDb):
    def __init__(self):
        super().__init__()
        self.deferred = []
        self.status_changes = []

    def defer_scan_after_rate_limit(self, _conn, scan_id, **kwargs):
        self.deferred.append((scan_id, kwargs))
        return True

    def set_scan_status_if_active(self, _conn, scan_id, status, **kwargs):
        self.status_changes.append((scan_id, status, kwargs))
        return True


@pytest.fixture
def throttles(monkeypatch):
    seen = []
    monkeypatch.setattr(worker_module, "report_throttle", lambda kind, **kw: seen.append((kind, kw.get("source"))))
    monkeypatch.setattr(processor_module, "report_throttle", lambda kind, **kw: seen.append((kind, kw.get("source"))))
    return seen


def run_scan_unit(monkeypatch, tmp_path, harness):
    """One pass of Worker.run_scan_once whose scan work is one unit job (bound to row 9)."""

    root = tmp_path / "job"
    root.mkdir(exist_ok=True)
    prepared = SimpleNamespace(
        workspace=SimpleNamespace(root_dir=str(root), env={"HOME": str(tmp_path / "home")}),
        repo_dir=str(root / "repo"),
        checked_out_commit="abc",
        layout="layout",
        manifest_json='{"dependencies":[]}',
    )
    db = ScanDb()
    worker = Worker(SimpleNamespace(retry_count=2, data_dir=str(tmp_path / "data"), github_token=None), db=db)
    worker._new_scan_container_allowed = lambda _scan_id: True
    worker._worker_can_pick_job = lambda _worker_id: True
    worker._reserve_scan = lambda: scan_row()
    worker._release_scan = lambda _scan_id: None
    worker._schedule_post_task_cleanup = lambda: None
    worker._record_scan_claim_result = lambda *_args, **_kwargs: None
    monkeypatch.setattr(worker_module, "prepare_dependency_workspace", lambda **_kwargs: prepared)
    monkeypatch.setattr(worker_module, "cleanup_workspace", lambda _workspace: None)
    monkeypatch.setattr(worker_module, "mark_provider_account_rate_limited", lambda *_args: None)
    job = Job(
        step=step(3, 2),
        state=State(prev_id=9, prev_table="workflows.step_results", repeat_run=1, context={"repo_full": "o/r"}),
    )
    worker.process_scan = lambda scan, worker_id: worker.execute_job(scan=scan, workflow_id=3, job=job, harness=harness)
    did_work = worker.run_scan_once(worker_id=1)
    return did_work, db


def test_scan_refusal_is_not_a_throttle_and_is_not_retried(monkeypatch, tmp_path, runtime_config, throttles):
    harness = ScriptedHarness([HarnessError("blocked", code="cyber_safety_blocked"), VALID, VALID])

    did_work, db = run_scan_unit(monkeypatch, tmp_path, harness)

    assert did_work is True
    assert len(harness.calls) == 1, "a refusal is never retried"
    assert throttles == [], "a refusal is never reported as a throttle"
    assert db.metadata[0]["status"] == "failed"
    assert db.metadata[0]["phase"] == UNIT_REFUSED_PHASE, "the unit is recorded as refused"
    assert db.deferred == []
    assert [change for change in db.status_changes if change[1] == "failed"] == [], "the scan continues"


def test_scan_rate_limit_is_a_throttle_that_neither_fails_nor_loses_the_unit(
    monkeypatch, tmp_path, runtime_config, throttles
):
    harness = ScriptedHarness([HarnessError("slow down", code="rate_limited", retry_after_seconds=5), VALID])

    did_work, db = run_scan_unit(monkeypatch, tmp_path, harness)

    assert did_work is True
    assert len(harness.calls) == 1
    assert throttles == [("rate_limited", "scan")]
    # The unit is interrupted, not failed or given up, so it runs again when the scan resumes.
    assert db.metadata[0]["status"] == "interrupted"
    assert db.metadata[0]["phase"] == "interrupted"
    assert db.metadata[0]["phase"] not in (UNIT_FAILED_PHASE, UNIT_REFUSED_PHASE)
    assert [scan_id for scan_id, _ in db.deferred] == [scan_row()["id"]]
    assert db.deferred[0][1]["limit_kind"] == "rate_limited"
    assert [change for change in db.status_changes if change[1] == "failed"] == []


def test_assessment_refusal_is_not_a_throttle(repo, tmp_path, throttles):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["validation"] = lambda **_: HarnessError("blocked", code="cyber_safety_blocked")
    run_until_idle(processor, store, harness)
    assert len([call for call in harness.calls if call["stage"] == "validation"]) == 1
    assert throttles == []


def test_assessment_rate_limit_is_a_throttle_and_keeps_the_job(repo, tmp_path, throttles):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = default_harness()
    harness.responders["dedupe"] = [HarnessError("slow down", code="rate_limited", retry_after_seconds=5)]
    run_until_idle(processor, store, harness)
    job = next(job for job in store.jobs if job["stage"] == "dedupe" and job["kind"] == "model")
    assert job["status"] == "pending", "the job is deferred, not failed or dropped"
    assert throttles == [("rate_limited", "assessment")]
    assert store.assessments[1]["status"] == "running"


@pytest.fixture
def repo(tmp_path):
    from test_assessment_processor import APP_SOURCE

    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text(APP_SOURCE)
    return root


def test_default_mode_is_fixed_and_never_refuses_units(monkeypatch, tmp_path):
    monkeypatch.delenv("ENGINE_CONCURRENCY_MODE", raising=False)
    monkeypatch.setenv("ENGINE_RUNTIME_CONFIG_PATH", str(tmp_path / "missing.env"))
    assert concurrency_mode(str(tmp_path)) == "fixed"
    settings = load_adaptive_settings(str(tmp_path))
    assert settings.adaptive is False
    controller = ConcurrencyController("scan", maximum_provider=lambda: 3, settings_provider=lambda: settings)
    assert all(controller.try_acquire() for _ in range(10)), "fixed mode never refuses a unit"
    controller.record_throttle("rate_limited", source="test")
    assert controller.try_acquire() is True, "a throttle does not limit units in fixed mode"


def _codex_program_harness(*, allowed, unknown):
    return CodexHarness(
        60,
        model_provider="codex",
        cyber_access_program="daybreak_blue",
        allowed_access_programs=allowed,
        unknown_access_programs=unknown,
    )


def test_unknown_access_program_defers_the_scan_without_failing_or_throttling(
    monkeypatch, tmp_path, runtime_config, throttles
):
    monkeypatch.setattr(harnesses_module, "_run_process", lambda *a, **k: pytest.fail("Codex must not be started"))
    harness = _codex_program_harness(allowed=[], unknown=["standard", "daybreak_blue"])

    did_work, db = run_scan_unit(monkeypatch, tmp_path, harness)

    assert did_work is True
    assert throttles == [], "an unreadable catalog is not provider throttling"
    assert db.metadata[0]["status"] == "interrupted", "the unit is re-run later, not failed or given up"
    assert len(db.deferred) == 1
    scan_id, deferral = db.deferred[0]
    assert deferral["limit_kind"] == "access_program_unknown"
    assert deferral["autoscale_workers"] is False
    assert deferral["retry_after_seconds"] >= 60
    assert [change for change in db.status_changes if change[1] == "failed"] == [], "the scan is not failed"


def test_known_unavailable_access_program_still_fails_the_scan(monkeypatch, tmp_path, runtime_config, throttles):
    monkeypatch.setattr(harnesses_module, "_run_process", lambda *a, **k: pytest.fail("Codex must not be started"))
    harness = _codex_program_harness(allowed=["standard"], unknown=[])

    did_work, db = run_scan_unit(monkeypatch, tmp_path, harness)

    assert did_work is True
    assert db.deferred == [], "a program the catalog does not list is never retried"
    assert db.metadata[0]["status"] == "failed"
    assert [change[1] for change in db.status_changes] == ["failed"]
    assert db.audit_events[1]["payload"]["error_code"] == "access_program_unavailable"
    assert db.audit_events[1]["payload"]["retryable"] is False
