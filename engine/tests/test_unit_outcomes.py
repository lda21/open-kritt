"""A failed or refused analysis unit is recorded and the scan continues."""

import os
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from test_job_audit import VALID, ScriptedHarness, StepDb, scan_row

from open_kritt_engine import worker as worker_module
from open_kritt_engine.harnesses import HarnessError
from open_kritt_engine.models import Job, State, Step, Workflow
from open_kritt_engine.schema import OutputValidationError
from open_kritt_engine.unit_outcomes import (
    UNIT_FAILED_PHASE,
    UNIT_REFUSED_PHASE,
    abandoned_unit_phase,
    analysis_record,
    describe_unit,
    failed_unit_entry,
    not_started_entry,
)
from open_kritt_engine.worker import StepExecutionError, Worker

COVERAGE_UNIT = {
    "unit_id": "orders-api-write",
    "unit_scope": "Order write endpoints of the API project and the shared data library they call",
    "unit_locations": ["src/Orders/OrdersController.cs", "src/Shared/Data/OrderRepository.cs"],
}


def test_only_unit_local_failures_of_bound_jobs_are_given_up():
    assert abandoned_unit_phase(5, HarnessError("t", code="timeout")) == UNIT_FAILED_PHASE
    assert abandoned_unit_phase(5, HarnessError("x", code="invalid_output")) == UNIT_FAILED_PHASE
    assert abandoned_unit_phase(5, OutputValidationError("bad")) == UNIT_FAILED_PHASE
    assert abandoned_unit_phase(5, HarnessError("c", code="cyber_safety_blocked")) == UNIT_REFUSED_PHASE
    # Systemic failures would hit every unit: they still fail the scan.
    for code in ("auth_failed", "model_unavailable", "configuration_error", "network_error", "quota_exceeded"):
        assert abandoned_unit_phase(5, HarnessError("s", code=code)) is None
    # Root and consume-all batch jobs feed every later unit.
    assert abandoned_unit_phase(0, HarnessError("t", code="timeout")) is None
    assert abandoned_unit_phase(5, None) is None
    assert abandoned_unit_phase(5, RuntimeError("other")) is None


def test_describe_unit_uses_coverage_fields_then_generic_fields():
    unit_id, scope = describe_unit(COVERAGE_UNIT, step_name="analyse", step_id=3, prev_id=9)
    assert unit_id == "orders-api-write"
    assert scope.startswith("Order write endpoints")
    assert "src/Shared/Data/OrderRepository.cs" in scope

    flow = {"flow_summary": "upload handler writes file", "flow_file_path": "api/upload.py", "flow_line": 42}
    unit_id, scope = describe_unit(flow, step_name="investigate", step_id=4, prev_id=17, repeat_run=2)
    assert unit_id == "investigate#17 (run 2)"
    assert scope == "upload handler writes file; api/upload.py:42"

    assert describe_unit(None, step_name=None, step_id=4, prev_id=17) == ("step 4#17", "input row 17 of step 4")


def test_entries_follow_the_contract_shape():
    row = {
        "step_id": 3,
        "prev_id": 9,
        "repeat_run": 1,
        "attempts": 3,
        "refused": False,
        "abandoned": True,
        "error": "step failed after 3 attempts: attempt 1: timeout",
        "step_name": "analyse",
        "unit": COVERAGE_UNIT,
    }
    entry = failed_unit_entry(row, workflow_name="security-coverage-authn-authz")
    assert set(entry) == {"unit_id", "scope", "workflow", "status", "reason", "attempts"}
    assert entry["status"] == "failed"
    assert entry["attempts"] == 3
    assert entry["workflow"] == "security-coverage-authn-authz"
    assert failed_unit_entry({**row, "refused": True, "attempts": 1}, workflow_name=None)["status"] == "refused"
    skipped = failed_unit_entry({**row, "abandoned": False}, workflow_name=None, skipped=True)
    assert skipped["reason"].startswith("Skipped by configuration.skip_attempted_step_ids")

    root = Job(step=step(1, 0, name="inventory"), state=State(prev_id=0, prev_table=None, repeat_run=1, context={}))
    unit = Job(
        step=step(3, 2, name="analyse"),
        state=State(prev_id=9, prev_table="workflows.step_results", repeat_run=1, context={}, output=COVERAGE_UNIT),
    )
    entries = [not_started_entry(job, workflow_name="wf", reason="limit") for job in (root, unit)]
    assert [entry["status"] for entry in entries] == ["not_started", "not_started"]
    assert entries[0]["unit_id"] == "inventory"
    assert "not known" in entries[0]["scope"]
    assert entries[1]["unit_id"] == "orders-api-write"
    assert analysis_record([]) == {"incomplete_units": [], "analysis_complete": True}
    assert analysis_record(entries)["analysis_complete"] is False


def step(step_id, depth, *, name="s", is_last=False):
    return Step(
        id=step_id,
        content="Check {{repo_full}}",
        output_format='{"thing":"string"}',
        name=name,
        depth=depth,
        multi_output=False,
        is_last_step=is_last,
        output_table="workflows.step_results",
        order=1,
    )


@pytest.fixture
def runtime_config(monkeypatch, tmp_path):
    path = tmp_path / "engine-runtime.env"
    path.write_text("ENGINE_RETRY_COUNT=2\nENGINE_CYBER_SAFETY_RETRY_COUNT=0\n", encoding="utf-8")
    monkeypatch.setenv("ENGINE_RUNTIME_CONFIG_PATH", str(path))


def run_job(monkeypatch, tmp_path, harness, *, prev_id):
    root = tmp_path / "job"
    root.mkdir(exist_ok=True)
    prepared = SimpleNamespace(
        workspace=SimpleNamespace(root_dir=str(root), env={"HOME": str(tmp_path / "home")}),
        repo_dir=str(root / "repo"),
        checked_out_commit="abc",
        layout="layout",
        manifest_json='{"dependencies":[]}',
    )
    db = StepDb()
    worker = Worker(SimpleNamespace(retry_count=2, data_dir=str(tmp_path / "data"), github_token=None), db=db)
    worker._new_scan_container_allowed = lambda _scan_id: True
    monkeypatch.setattr(worker_module, "prepare_dependency_workspace", lambda **_kwargs: prepared)
    monkeypatch.setattr(worker_module, "cleanup_workspace", lambda _workspace: None)
    job = Job(
        step=step(3, 2),
        state=State(
            prev_id=prev_id,
            prev_table="workflows.step_results" if prev_id else None,
            repeat_run=1,
            context={"repo_full": "owner/repo"},
        ),
    )
    return worker.execute_job(scan=scan_row(), workflow_id=3, job=job, harness=harness), db


def test_unit_that_keeps_failing_is_given_up_after_its_retries(monkeypatch, tmp_path, runtime_config):
    timeout = HarnessError("slow", code="timeout")
    harness = ScriptedHarness([timeout, timeout, timeout])

    claimed, db = run_job(monkeypatch, tmp_path, harness, prev_id=9)

    assert claimed is True
    assert len(harness.calls) == 3  # retries unchanged
    assert db.metadata[0]["status"] == "failed"
    assert db.metadata[0]["phase"] == UNIT_FAILED_PHASE


def test_refused_unit_stops_without_retry(monkeypatch, tmp_path, runtime_config):
    harness = ScriptedHarness([HarnessError("blocked", code="cyber_safety_blocked"), VALID])

    claimed, db = run_job(monkeypatch, tmp_path, harness, prev_id=9)

    assert claimed is True
    assert len(harness.calls) == 1
    assert db.metadata[0]["phase"] == UNIT_REFUSED_PHASE


def test_systemic_and_root_job_failures_still_fail_the_scan(monkeypatch, tmp_path, runtime_config):
    with pytest.raises(StepExecutionError):
        run_job(monkeypatch, tmp_path, ScriptedHarness([HarnessError("no", code="auth_failed")]), prev_id=9)
    timeout = HarnessError("slow", code="timeout")
    with pytest.raises(StepExecutionError):
        run_job(monkeypatch, tmp_path, ScriptedHarness([timeout, timeout, timeout]), prev_id=0)


class Conn:
    def commit(self):
        pass


class QueueDb:
    """Two-depth workflow: inventory produced units 11 and 12; unit 11 was given up."""

    def __init__(self, *, scan):
        self.scan = scan
        self.recorded = None
        self.finished = None
        self.transitions = []

    @contextmanager
    def connect(self):
        yield Conn()

    def load_workflow(self, _conn, workflow_id):
        return Workflow(id=workflow_id, name="wf", steps=(step(1, 0, name="inventory"), step(2, 1, is_last=True)))

    def load_scan(self, _conn, _scan_id):
        return self.scan

    def load_completed_metadata(self, _conn, _scan_id):
        return self.completed

    def load_claimed_metadata(self, _conn, _scan_id):
        return set(self.completed)

    def load_abandoned_unit_keys(self, _conn, _scan_id):
        return {(2, 11, "workflows.step_results", 1)}

    def load_failed_unit_rows(self, _conn, _scan_id):
        return [
            {
                "step_id": 2,
                "prev_id": 11,
                "prev_table": "workflows.step_results",
                "repeat_run": 1,
                "attempts": 3,
                "abandoned": True,
                "refused": False,
                "error": "step failed after 3 attempts",
                "step_name": "analyse",
                "unit": {"unit_id": "u-11", "unit_scope": "module A"},
            }
        ]

    def load_step_results(self, _conn, _scan_id):
        from open_kritt_engine.models import StepResultRow

        rows = [
            StepResultRow(id=row_id, step_id=1, prev_id=0, prev_table=None, repeat_run=1, json_answer={"unit_id": uid})
            for row_id, uid in ((11, "u-11"), (12, "u-12"))
        ]
        return {(1, 0, None, 1): rows}

    def set_scan_status_if_current(self, _conn, _scan_id, current, status, **_kwargs):
        self.transitions.append((current, status))
        if self.scan["status"] != current:
            return False
        self.scan = {**self.scan, "status": status}
        return True

    def record_scan_analysis_outcome(self, _conn, _scan_id, record):
        self.recorded = record

    def finish_scan_at_job_limit(self, _conn, _scan_id, *, continue_to_post_processing, record):
        self.finished = {"continue": continue_to_post_processing, "record": record}
        self.scan = {**self.scan, "status": "post_processing" if continue_to_post_processing else "stopped"}
        return True


def queue_worker(monkeypatch, db, *, execute_job):
    worker = Worker(SimpleNamespace(data_dir="/tmp", database_url=""), db=db)
    monkeypatch.setattr(worker, "_worker_can_pick_job", lambda _worker_id: True)
    monkeypatch.setattr(worker, "_ensure_scan_cache_prewarmed", lambda *_args, **_kwargs: False)
    monkeypatch.setattr(worker, "_new_scan_container_allowed", lambda _scan_id: True)
    monkeypatch.setattr(worker, "_harness_for_model_selection", lambda _selection: object())
    monkeypatch.setattr(worker, "execute_job", execute_job)
    monkeypatch.setattr(worker.post_processor, "process_once", lambda *_args: False)
    return worker


def base_scan(**fields):
    return {
        "id": 7,
        "workflow_id": 3,
        "repo_full": "owner/repo",
        "repo_scope": "full",
        "commit_sha": "HEAD",
        "dependencies": [],
        "configuration": {},
        "model": "m",
        "harness": "codex",
        "status": "running",
        **fields,
    }


def test_scan_moves_to_post_processing_and_records_the_given_up_unit(monkeypatch):
    db = QueueDb(scan=base_scan())
    db.completed = {(1, 0, None, 1), (2, 12, "workflows.step_results", 1)}

    def execute_job(**_kwargs):
        raise AssertionError("the given-up unit must not be re-queued")

    worker = queue_worker(monkeypatch, db, execute_job=execute_job)
    worker.process_scan(db.scan)

    assert ("running", "post_processing") in db.transitions
    assert db.recorded["analysis_complete"] is False
    assert db.recorded["incomplete_units"] == [
        {
            "unit_id": "u-11",
            "scope": "module A",
            "workflow": "wf",
            "status": "failed",
            "reason": "step failed after 3 attempts",
            "attempts": 3,
        }
    ]


@pytest.mark.parametrize(("action", "expected_continue"), [(None, False), ("complete", True)])
def test_job_limit_lists_units_that_were_not_started(monkeypatch, action, expected_continue):
    configuration = {"job_limit_action": action} if action else {}
    db = QueueDb(scan=base_scan(job_limit=2, jobs_started=2, configuration=configuration))
    db.completed = {(1, 0, None, 1)}

    worker = queue_worker(monkeypatch, db, execute_job=lambda **_kwargs: False)
    worker.process_scan(db.scan)

    assert db.finished["continue"] is expected_continue
    units = db.finished["record"]["incomplete_units"]
    assert [(unit["unit_id"], unit["status"]) for unit in units] == [("u-11", "failed"), ("u-12", "not_started")]
    assert "job limit of 2" in units[1]["reason"]
    assert db.finished["record"]["analysis_complete"] is False


# ---------------------------------------------------------------------------
# PostgreSQL integration (skipped unless OPENKRITT_TEST_DATABASE_URL is set)
# ---------------------------------------------------------------------------

DATABASE_URL = os.getenv("OPENKRITT_TEST_DATABASE_URL", "")


@pytest.fixture
def pg():
    if not DATABASE_URL:
        pytest.skip("OPENKRITT_TEST_DATABASE_URL is not set")
    psycopg = pytest.importorskip("psycopg")
    from psycopg.rows import dict_row

    connection = psycopg.connect(DATABASE_URL, row_factory=dict_row)
    try:
        yield connection
    finally:
        connection.rollback()
        connection.close()


def _metadata(conn, scan_id, *, step_id, prev_id, status, phase, error):
    conn.execute(
        """
        INSERT INTO workflows.step_metadata
            (scan_id, workflow_id, step_id, prev_id, prev_table, repeat_run, status, phase, error,
             prompt_template, prompt_filled, run_started_at)
        VALUES (%s, 1, %s, %s, 'workflows.step_results', 1, %s, %s, %s, 't', 'p', now())
        """,
        (scan_id, step_id, prev_id, status, phase, error),
    )


def test_postgres_unit_outcome_queries(pg):
    from open_kritt_engine.db import Database

    db = Database("")
    scan_id = pg.execute(
        """
        INSERT INTO public.scans
            (workflow_id, post_script_id, repo_full, commit_sha, repo_scope, dependencies, configuration, model,
             harness, status, scopes, job_limit, jobs_started)
        VALUES (1, 1, 'example/app', 'abc', 'full', '{}', '{}', 'm', 'codex', 'running',
                '{"files": [], "lines": []}', 3, 3)
        RETURNING id
        """
    ).fetchone()["id"]
    unit_row = db.insert_step_result(
        pg,
        scan_id=scan_id,
        workflow_id=1,
        step_id=1,
        depth=0,
        prev_id=0,
        prev_table=None,
        repeat_run=1,
        json_answer={"unit_id": "u-1", "unit_scope": "module A"},
    )
    _metadata(pg, scan_id, step_id=2, prev_id=unit_row, status="failed", phase=UNIT_FAILED_PHASE, error="step failed")
    for attempt in (1, 2, 3):
        _metadata(
            pg, scan_id, step_id=2, prev_id=unit_row, status="failed", phase="failed", error=f"attempt {attempt}: x"
        )
    _metadata(pg, scan_id, step_id=2, prev_id=999, status="failed", phase="failed", error="attempt 1: y")
    _metadata(pg, scan_id, step_id=2, prev_id=999, status="completed", phase="completed", error=None)

    assert db.load_abandoned_unit_keys(pg, scan_id) == {(2, unit_row, "workflows.step_results", 1)}
    rows = db.load_failed_unit_rows(pg, scan_id)
    assert len(rows) == 1, "a key that later completed is not incomplete"
    assert rows[0]["attempts"] == 3
    assert rows[0]["abandoned"] is True and rows[0]["refused"] is False
    assert rows[0]["error"] == "step failed"
    assert rows[0]["unit"] == {"unit_id": "u-1", "unit_scope": "module A"}

    db.record_scan_analysis_outcome(pg, scan_id, analysis_record([]))
    reasoning = pg.execute("SELECT reasoning FROM public.scans WHERE id = %s", (scan_id,)).fetchone()["reasoning"]
    assert reasoning == {"incomplete_units": [], "analysis_complete": True}

    entry = failed_unit_entry(rows[0], workflow_name="wf")
    assert db.finish_scan_at_job_limit(pg, scan_id, continue_to_post_processing=True, record=analysis_record([entry]))
    scan = pg.execute("SELECT status, reasoning FROM public.scans WHERE id = %s", (scan_id,)).fetchone()
    assert scan["status"] == "post_processing"
    assert scan["reasoning"]["code"] == "job_limit_reached"
    assert scan["reasoning"]["incomplete_units"][0]["unit_id"] == "u-1"
    assert scan["reasoning"]["analysis_complete"] is False
