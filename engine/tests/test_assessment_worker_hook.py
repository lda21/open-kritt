from contextlib import contextmanager
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from open_kritt_engine.assessments import worker_hook
from open_kritt_engine.assessments.db import PostgresAssessmentStore
from open_kritt_engine.assessments.processor import AssessmentProcessor
from open_kritt_engine.assessments.verification_runner import (
    VERIFICATION_EVIDENCE_WORKSPACE_OFFSET,
    VERIFICATION_JOB_WORKSPACE_OFFSET,
    VerificationProcessor,
)
from open_kritt_engine.assessments.verification_store import PostgresVerificationStore
from open_kritt_engine.assessments.worker_hook import (
    ASSESSMENT_WORKERS_SETTING,
    AssessmentScheduler,
    retain_assessment_artifacts,
    run_pool_iteration,
    scheduler_for,
)
from open_kritt_engine.db import Database


class FakeWorker:
    def __init__(self, tmp_path, *, db=None, scan_work=(), can_pick=True, memory_ok=True):
        self.db = db if db is not None else object()
        self.config = SimpleNamespace(data_dir=str(tmp_path))
        self.scan_work = list(scan_work)
        self.scan_calls = []
        self.can_pick = can_pick
        self.memory_ok = memory_ok

    def run_scan_once(self, *, worker_id):
        self.scan_calls.append(worker_id)
        return self.scan_work.pop(0) if self.scan_work else False

    def _worker_can_pick_job(self, worker_id):
        return self.can_pick

    def _memory_allows_new_runner(self):
        return self.memory_ok

    def runtime_min_free_storage_bytes(self):
        return 0

    def runtime_ignore_low_storage(self):
        return False

    def _harness_for_model_selection(self, selection):
        raise AssertionError("not used by the fake processor")


class FakeStore:
    def __init__(self, ids=(1,)):
        self.ids = list(ids)
        self.queries = 0

    @contextmanager
    def connect(self):
        yield SimpleNamespace(commit=lambda: None)

    def next_assessment_ids(self, conn, *, exclude, limit):
        self.queries += 1
        return self.ids[:limit]


class FakeProcessor:
    def __init__(self, results=None, error=None):
        self.results = results
        self.error = error
        self.calls = []

    def process_once(self, assessment, harness_for_selection):
        self.calls.append(assessment["id"])
        if self.error:
            raise self.error
        if self.results is None:
            return True
        return self.results.pop(0) if self.results else False


@pytest.fixture(autouse=True)
def default_capacity(monkeypatch):
    monkeypatch.delenv(ASSESSMENT_WORKERS_SETTING, raising=False)


def scheduler(worker, *, store=None, processor=None):
    return AssessmentScheduler(worker, store=store or FakeStore(), processor=processor or FakeProcessor())


def test_fake_databases_fall_back_to_scan_work_only(tmp_path):
    worker = FakeWorker(tmp_path, scan_work=[True])
    assert run_pool_iteration(worker, 0) is True
    assert run_pool_iteration(worker, 0) is False
    assert worker.scan_calls == [0, 0]
    assert not hasattr(worker, "_assessment_scheduler")
    assert scheduler_for(worker) is None


def test_retention_is_a_no_op_for_fake_databases():
    workspace_ids, scan_ids, scans = {1}, {2}, [{"id": 2}]
    out = retain_assessment_artifacts(
        object(),
        None,
        workspace_ids,
        scan_ids,
        scans,
        retain_finished_after=datetime.now(timezone.utc),
        retain_inactive_after=datetime.now(timezone.utc),
    )
    assert out is scans
    assert (workspace_ids, scan_ids) == ({1}, {2})


def test_retention_extends_sets_without_duplicating_scans(monkeypatch):
    def fake_retention(self, conn, **kwargs):
        assert kwargs["job_offset"] < kwargs["evidence_offset"]
        return [1_500_000_007, 1_900_000_003], [{"id": 2, "repo": "a"}, {"id": 5, "repo": "b"}]

    def fake_verification_retention(self, conn, **kwargs):
        assert kwargs["job_offset"] == VERIFICATION_JOB_WORKSPACE_OFFSET
        assert kwargs["evidence_offset"] == VERIFICATION_EVIDENCE_WORKSPACE_OFFSET
        return {1_600_000_004, 1_800_000_002}, [{"id": 5, "repo": "b"}, {"id": 8, "repo": "c"}]

    monkeypatch.setattr(PostgresAssessmentStore, "artifact_retention", fake_retention)
    monkeypatch.setattr(PostgresVerificationStore, "active_workspace_ids", fake_verification_retention)
    workspace_ids, scan_ids = {1}, {2}
    out = retain_assessment_artifacts(
        Database("postgresql://unused"),
        None,
        workspace_ids,
        scan_ids,
        [{"id": 2}],
        retain_finished_after=datetime.now(timezone.utc),
        retain_inactive_after=datetime.now(timezone.utc),
    )
    # The run's shared read-only source tree (1.7e9 + run id) is kept with its evidence workspace.
    assert workspace_ids == {1, 1_500_000_007, 1_900_000_003, 1_600_000_004, 1_800_000_002, 1_700_000_002}
    assert scan_ids == {2, 5, 8}
    assert out == [{"id": 2}, {"id": 5, "repo": "b"}, {"id": 8, "repo": "c"}]


def test_retention_query_errors_propagate(monkeypatch):
    def broken(self, conn, **kwargs):
        raise RuntimeError("query failed")

    monkeypatch.setattr(PostgresAssessmentStore, "artifact_retention", broken)
    with pytest.raises(RuntimeError):
        retain_assessment_artifacts(
            Database("postgresql://unused"),
            None,
            set(),
            set(),
            [],
            retain_finished_after=datetime.now(timezone.utc),
            retain_inactive_after=datetime.now(timezone.utc),
        )


def test_scheduler_is_attached_once_for_real_databases(tmp_path):
    worker = FakeWorker(tmp_path, db=Database("postgresql://unused"))
    first = scheduler_for(worker)
    assert isinstance(first, AssessmentScheduler)
    assert isinstance(first.processor, AssessmentProcessor)
    assert isinstance(first.verifier, VerificationProcessor)
    assert scheduler_for(worker) is first


def test_threads_alternate_between_scan_and_assessment_work(tmp_path):
    worker = FakeWorker(tmp_path, scan_work=[True] * 10)
    processor = FakeProcessor()
    hook = scheduler(worker, processor=processor)
    kinds = []
    for _ in range(4):
        scans_before, assessments_before = len(worker.scan_calls), len(processor.calls)
        assert hook.iteration(0) is True
        kinds.append("assessment" if len(processor.calls) > assessments_before else "scan")
        assert len(worker.scan_calls) >= scans_before
    assert kinds == ["scan", "assessment", "scan", "assessment"]


def test_turns_are_tracked_per_thread(tmp_path):
    worker = FakeWorker(tmp_path, scan_work=[True] * 10)
    processor = FakeProcessor()
    hook = scheduler(worker, processor=processor)
    hook.iteration(0)
    hook.iteration(1)
    assert processor.calls == []
    hook.iteration(0)
    assert processor.calls == [1]


def test_assessment_work_runs_when_no_scan_is_waiting(tmp_path):
    worker = FakeWorker(tmp_path)
    processor = FakeProcessor()
    hook = scheduler(worker, processor=processor)
    assert hook.iteration(0) is True
    assert hook.iteration(0) is True
    assert processor.calls == [1, 1]


def test_idle_when_neither_kind_has_work(tmp_path):
    worker = FakeWorker(tmp_path)
    hook = scheduler(worker, processor=FakeProcessor(results=[]))
    assert hook.iteration(0) is False


def test_each_candidate_is_tried_until_one_has_work(tmp_path):
    processor = FakeProcessor(results=[False, True])
    hook = scheduler(FakeWorker(tmp_path), store=FakeStore([4, 7, 9]), processor=processor)
    assert hook.run_once(0) is True
    assert processor.calls == [4, 7]


def test_capacity_zero_disables_assessments(tmp_path, monkeypatch):
    monkeypatch.setenv(ASSESSMENT_WORKERS_SETTING, "0")
    store = FakeStore()
    hook = scheduler(FakeWorker(tmp_path, scan_work=[True]), store=store)
    assert hook.capacity() == 0
    assert hook.run_once(0) is False
    assert store.queries == 0
    assert hook.iteration(0) is True  # scans still run


@pytest.mark.parametrize(("value", "expected"), [("3", 3), ("65", 1), ("-1", 1), ("x", 1)])
def test_capacity_setting_is_bounded(tmp_path, monkeypatch, value, expected):
    monkeypatch.setenv(ASSESSMENT_WORKERS_SETTING, value)
    assert scheduler(FakeWorker(tmp_path)).capacity() == expected


def test_slots_bound_concurrent_assessment_threads(tmp_path, monkeypatch):
    monkeypatch.setenv(ASSESSMENT_WORKERS_SETTING, "2")
    hook = scheduler(FakeWorker(tmp_path))
    assert hook._acquire() and hook._acquire()
    assert not hook._acquire()
    hook._release()
    assert hook._acquire()


@pytest.mark.parametrize(("can_pick", "memory_ok"), [(False, True), (True, False)])
def test_admission_checks_gate_assessment_work(tmp_path, can_pick, memory_ok):
    processor = FakeProcessor()
    hook = scheduler(FakeWorker(tmp_path, can_pick=can_pick, memory_ok=memory_ok), processor=processor)
    assert hook.run_once(0) is False
    assert processor.calls == []
    assert hook._in_use == 0


def test_low_storage_gates_assessment_work(tmp_path):
    worker = FakeWorker(tmp_path)
    worker.runtime_min_free_storage_bytes = lambda: 1 << 62
    processor = FakeProcessor()
    assert scheduler(worker, processor=processor).run_once(0) is False
    assert processor.calls == []
    worker.runtime_ignore_low_storage = lambda: True
    assert scheduler(worker, processor=processor).run_once(0) is True


def test_assessment_errors_never_stop_scan_work(tmp_path, monkeypatch, caplog):
    worker = FakeWorker(tmp_path, scan_work=[True, True])
    hook = scheduler(worker, processor=FakeProcessor(error=RuntimeError("boom")))
    clock = iter([1000.0, 1001.0, 1100.0])
    monkeypatch.setattr(worker_hook.time, "monotonic", lambda: next(clock))
    assert hook.run_once(0) is False
    assert hook.run_once(0) is False
    assert hook.run_once(0) is False
    assert hook._in_use == 0
    assert sum("security assessment scheduling failed" in record.message for record in caplog.records) == 2
    assert hook.iteration(0) is True


class PromotingStore(FakeStore):
    def __init__(self, *, error=None):
        super().__init__(ids=())
        self.promotions = 0
        self.error = error

    def promote_waiting_assessments(self, conn):
        self.promotions += 1
        if self.error:
            raise self.error
        return [{"id": 3, "status": "pending"}]


def test_waiting_assessments_are_promoted_at_most_every_few_seconds(tmp_path, monkeypatch):
    store = PromotingStore()
    hook = scheduler(FakeWorker(tmp_path), store=store)
    clock = iter([100.0, 101.0, 100.0 + worker_hook.PROMOTION_INTERVAL_SECONDS + 1])
    monkeypatch.setattr(worker_hook.time, "perf_counter", lambda: next(clock))
    assert hook.promote_waiting() == 1
    assert hook.promote_waiting() == 0
    assert hook.promote_waiting() == 1
    assert store.promotions == 2


def test_promotion_errors_never_stop_work(tmp_path):
    worker = FakeWorker(tmp_path, scan_work=[True])
    hook = scheduler(worker, store=PromotingStore(error=RuntimeError("db down")))
    assert hook.promote_waiting() == 0
    assert hook.iteration(0) is True


def test_capacity_zero_skips_promotion(tmp_path, monkeypatch):
    monkeypatch.setenv(ASSESSMENT_WORKERS_SETTING, "0")
    store = PromotingStore()
    assert scheduler(FakeWorker(tmp_path), store=store).run_once(0) is False
    assert store.promotions == 0
