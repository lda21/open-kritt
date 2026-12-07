import json
import threading
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from open_kritt_engine import adaptive_concurrency
from open_kritt_engine.adaptive_concurrency import (
    AdaptiveSettings,
    ConcurrencyController,
    SlotGuard,
    load_adaptive_settings,
    report_throttle,
)
from open_kritt_engine.concurrency_monitor import EngineConcurrency, write_status_file
from open_kritt_engine.host_metrics import HostMetrics, HostMetricsSampler, read_pressure


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakeSampler:
    def __init__(self, **values):
        self.values = values
        self.error = None

    def sample(self):
        if self.error:
            raise self.error
        return HostMetrics(sampled_at=0.0, **self.values)


def adaptive(**changes):
    base = dict(
        mode="adaptive",
        minimum=2,
        initial=4,
        interval_seconds=10.0,
        throttle_backoff=0.5,
        throttle_cooldown_seconds=60.0,
    )
    base.update(changes)
    return AdaptiveSettings(**base)


def controller(settings=None, *, maximum=8, sampler=None, clock=None):
    holder = {"settings": settings or adaptive(), "maximum": maximum}
    clock = clock or Clock()
    ctl = ConcurrencyController(
        "scan",
        settings_provider=lambda: holder["settings"],
        maximum_provider=lambda: holder["maximum"],
        sampler=sampler if sampler is not None else FakeSampler(cpu_busy_fraction=0.3),
        clock=clock,
    )
    return ctl, holder, clock


def saturate(ctl):
    """Fill every slot and register one waiting unit."""

    acquired = 0
    while ctl.try_acquire():
        acquired += 1
    return acquired


def drain(ctl, count):
    for _ in range(count):
        ctl.release(did_work=True, duration_seconds=60.0)


def step(ctl, clock, seconds=10.0):
    clock.advance(seconds)
    ctl.update()
    return ctl.target()


def test_fixed_mode_never_refuses_and_targets_the_configured_maximum():
    ctl, _holder, _clock = controller(AdaptiveSettings(mode="fixed"), maximum=3)
    assert all(ctl.try_acquire() for _ in range(10))
    assert ctl.target() == 3
    assert ctl.snapshot()["state"] == "fixed"
    ctl.record_throttle("rate_limited")
    assert ctl.target() == 3


def test_adaptive_starts_at_initial_and_grows_one_step_per_interval_while_work_waits():
    ctl, _holder, clock = controller()
    assert ctl.target() == 4
    targets = []
    for _ in range(6):
        busy = saturate(ctl)
        targets.append(step(ctl, clock))
        drain(ctl, busy)
    assert targets == [5, 6, 7, 8, 8, 8]
    assert ctl.snapshot()["maximum"] == 8


def test_no_growth_without_waiting_work():
    ctl, _holder, clock = controller()
    assert ctl.target() == 4
    assert step(ctl, clock) == 4
    assert ctl.snapshot()["state"] == "steady"


def test_cpu_pressure_lowers_target_by_one_per_interval_down_to_the_minimum():
    sampler = FakeSampler(cpu_busy_fraction=0.97)
    ctl, _holder, clock = controller(sampler=sampler)
    assert ctl.target() == 4
    assert [step(ctl, clock) for _ in range(4)] == [3, 2, 2, 2]
    snapshot = ctl.snapshot()
    assert snapshot["state"] == "pressure"
    assert any("cpu" in reason for reason in snapshot["reasons"])


def test_cpu_between_low_and_high_holds_growth():
    ctl, _holder, clock = controller(sampler=FakeSampler(cpu_busy_fraction=0.8))
    ctl.target()
    saturate(ctl)
    assert step(ctl, clock) == 4
    assert ctl.snapshot()["state"] == "holding"


@pytest.mark.parametrize(
    "values",
    [
        {"memory_total_bytes": 100, "memory_available_bytes": 8},
        {"cpu_busy_fraction": 0.2, "io_pressure": 35.0},
        {"cpu_busy_fraction": 0.2, "memory_pressure": 25.0},
    ],
)
def test_memory_and_stall_pressure_lower_the_target(values):
    ctl, _holder, clock = controller(sampler=FakeSampler(**values))
    ctl.target()
    assert step(ctl, clock) == 3


def test_severe_memory_shortage_backs_off_multiplicatively():
    sampler = FakeSampler(memory_total_bytes=100, memory_available_bytes=2)
    ctl, _holder, clock = controller(adaptive(initial=8, minimum=1), sampler=sampler)
    assert ctl.target() == 8
    assert step(ctl, clock) == 6


def test_throttle_halves_holds_during_cooldown_then_recovers_additively():
    ctl, _holder, clock = controller(adaptive(initial=8, minimum=1), maximum=8)
    assert ctl.target() == 8
    ctl.record_throttle("account_quota_limited", source="scan")
    assert ctl.target() == 4
    # A burst of throttles from parallel units within one interval is one decrease.
    ctl.record_throttle("rate_limited")
    ctl.record_throttle("provider_throttled")
    assert ctl.target() == 4

    held = []
    for _ in range(5):
        busy = saturate(ctl)
        held.append(step(ctl, clock))
        drain(ctl, busy)
    assert held == [4, 4, 4, 4, 4]
    assert ctl.snapshot()["backoff_active"] is True

    recovered = []
    for _ in range(5):
        busy = saturate(ctl)
        recovered.append(step(ctl, clock, 15.0))
        drain(ctl, busy)
    assert recovered[0] in (4, 5)
    assert recovered[-1] > 4
    assert all(b - a in (0, 1) for a, b in zip(recovered, recovered[1:], strict=False))
    snapshot = ctl.snapshot()
    assert snapshot["throttle_events"] == 3
    assert snapshot["throttle_events_by_kind"] == {
        "account_quota_limited": 1,
        "rate_limited": 1,
        "provider_throttled": 1,
    }


def test_repeated_throttles_after_the_burst_window_keep_halving_but_respect_the_minimum():
    ctl, _holder, clock = controller(adaptive(initial=8, minimum=2), maximum=8)
    ctl.target()
    observed = []
    for _ in range(4):
        ctl.record_throttle("rate_limited")
        observed.append(ctl.target())
        clock.advance(11)
    assert observed == [4, 2, 2, 2]


def test_throttle_never_marks_or_retries_units():
    ctl, _holder, _clock = controller()
    assert ctl.try_acquire()
    ctl.record_throttle("rate_limited")
    # The running unit keeps its slot; the controller only changes future admission.
    assert ctl.snapshot()["running"] == 1
    ctl.release(did_work=False)
    assert ctl.snapshot()["running"] == 0


@pytest.mark.parametrize("failure", ["raises", "empty"])
def test_unavailable_metrics_fall_back_to_the_configured_fixed_value(failure):
    sampler = FakeSampler()
    if failure == "raises":
        sampler.error = OSError("no /proc")
    ctl, _holder, clock = controller(adaptive(initial=3), maximum=7, sampler=sampler)
    assert ctl.target() == 7
    assert ctl.snapshot()["state"] == "fallback_no_metrics"
    # An active provider backoff is kept even without host metrics.
    ctl.record_throttle("rate_limited")
    assert step(ctl, clock) == 3
    clock.advance(120)
    assert step(ctl, clock) == 7


def test_bounds_follow_live_maximum_and_minimum():
    ctl, holder, clock = controller(adaptive(minimum=20, initial=30), maximum=8)
    assert ctl.target() == 8
    holder["maximum"] = 3
    assert step(ctl, clock) == 3
    holder["maximum"] = 0
    assert step(ctl, clock) == 0
    assert ctl.try_acquire() is False
    assert ctl.snapshot()["state"] == "disabled"


def test_switching_modes_is_live():
    ctl, holder, clock = controller(adaptive(initial=2), maximum=8)
    assert ctl.target() == 2
    holder["settings"] = AdaptiveSettings(mode="fixed")
    assert step(ctl, clock) == 8
    holder["settings"] = adaptive(initial=5)
    assert step(ctl, clock, 30.0) == 5  # applies at the end of the previous (fixed) interval


def test_rising_latency_blocks_growth():
    ctl, _holder, clock = controller()
    ctl.target()
    for _ in range(10):
        ctl.started()
        ctl.release(did_work=True, duration_seconds=60.0)
    for _ in range(5):
        ctl.started()
        ctl.release(did_work=True, duration_seconds=400.0)
    saturate(ctl)
    assert step(ctl, clock) == 4
    assert "job latency rising" in ctl.snapshot()["reasons"]


def test_disk_close_to_floor_blocks_growth():
    sampler = FakeSampler(cpu_busy_fraction=0.1, disk_free_bytes=120)
    ctl, _holder, clock = controller(adaptive(disk_floor_bytes=100), sampler=sampler)
    ctl.target()
    saturate(ctl)
    assert step(ctl, clock) == 4
    assert ctl.snapshot()["state"] == "holding"


def test_throughput_is_reported_per_minute():
    ctl, _holder, clock = controller()
    for _ in range(30):
        ctl.started()
        ctl.release(did_work=True, duration_seconds=1.0)
    assert ctl.snapshot()["jobs_per_minute"] == 3.0
    clock.advance(601)
    assert ctl.snapshot()["jobs_per_minute"] == 0.0
    assert ctl.snapshot()["completed_total"] == 30


def test_report_throttle_reaches_every_live_controller():
    first, _h1, _c1 = controller(adaptive(initial=8, minimum=1), maximum=8)
    second, _h2, _c2 = controller(adaptive(initial=6, minimum=1), maximum=8)
    first.target(), second.target()
    report_throttle("subagent_limited", source="test")
    assert (first.target(), second.target()) == (4, 3)


def test_report_throttle_never_raises(monkeypatch):
    class Broken:
        def record_throttle(self, *_args, **_kwargs):
            raise RuntimeError("boom")

    monkeypatch.setattr(adaptive_concurrency, "_CONTROLLERS", [Broken()])
    report_throttle("rate_limited")


def test_slot_guard_admits_and_releases():
    ctl, _holder, _clock = controller(adaptive(initial=2, minimum=1), maximum=2)
    with SlotGuard(ctl) as first, SlotGuard(ctl) as second, SlotGuard(ctl) as third:
        assert first.acquired and second.acquired and not third.acquired
        first.did_work = True
    snapshot = ctl.snapshot()
    assert snapshot["running"] == 0
    assert snapshot["completed_total"] == 1
    assert snapshot["waiting"] == 1


def test_concurrent_acquire_never_exceeds_target():
    ctl, _holder, _clock = controller(adaptive(initial=3, minimum=1), maximum=8)
    ctl.target()
    peak = {"now": 0, "max": 0}
    lock = threading.Lock()
    barrier = threading.Barrier(16)

    def run():
        barrier.wait()
        for _ in range(200):
            if ctl.try_acquire():
                with lock:
                    peak["now"] += 1
                    peak["max"] = max(peak["max"], peak["now"])
                with lock:
                    peak["now"] -= 1
                ctl.release(did_work=True, duration_seconds=0.0)

    threads = [threading.Thread(target=run) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert peak["max"] <= 3


def test_settings_are_read_from_the_live_runtime_file(tmp_path, monkeypatch):
    for name in adaptive_concurrency.ADAPTIVE_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    assert load_adaptive_settings(str(tmp_path)).mode == "fixed"
    path = tmp_path / "engine-runtime.env"
    path.write_text(
        path.read_text()
        + "\nENGINE_CONCURRENCY_MODE=adaptive\nENGINE_ADAPTIVE_MIN_WORKERS=3\n"
        + "ENGINE_ADAPTIVE_MIN_ASSESSMENT_WORKERS=2\nENGINE_ADAPTIVE_CPU_HIGH_PERCENT=80\n"
        + "ENGINE_ADAPTIVE_CPU_LOW_PERCENT=95\nENGINE_ADAPTIVE_THROTTLE_BACKOFF=7\n"
    )
    scan = load_adaptive_settings(str(tmp_path), pool="scan", disk_floor_bytes=5)
    assessment = load_adaptive_settings(str(tmp_path), pool="assessment")
    assert scan.adaptive and scan.minimum == 3 and scan.disk_floor_bytes == 5
    assert assessment.minimum == 2
    assert scan.cpu_high == pytest.approx(0.8)
    assert scan.cpu_low == pytest.approx(0.8)  # never above the high mark
    assert scan.throttle_backoff == 0.5  # out-of-range values keep the default


def test_unknown_mode_is_fixed(tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_CONCURRENCY_MODE", "turbo")
    assert load_adaptive_settings(None).mode == "fixed"


# -- host metrics -------------------------------------------------------------------------


def write_proc(root, *, stat, meminfo=None, loadavg="2.00 1.00 0.50 1/100 42\n", pressure=None):
    root.mkdir(parents=True, exist_ok=True)
    (root / "stat").write_text(stat)
    if meminfo is not None:
        (root / "meminfo").write_text(meminfo)
    (root / "loadavg").write_text(loadavg)
    if pressure:
        (root / "pressure").mkdir(exist_ok=True)
        for name, text in pressure.items():
            (root / "pressure" / name).write_text(text)


def test_sampler_reads_proc_stat_deltas_meminfo_and_pressure(tmp_path):
    proc = tmp_path / "proc"
    write_proc(
        proc,
        stat="cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 1 1 1\n",
        meminfo="MemTotal:       1000 kB\nMemAvailable:    250 kB\n",
        pressure={
            "io": "some avg10=12.50 avg60=1.00 avg300=0.00 total=1\nfull avg10=3.00 avg60=0 avg300=0 total=1\n",
            "memory": "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        },
    )
    clock = Clock()
    sampler = HostMetricsSampler(proc_root=proc, cgroup_root=tmp_path / "cg", clock=clock, cpu_count=4)
    first = sampler.sample()
    assert first.cpu_busy_fraction is None
    assert first.cpu_utilization == pytest.approx(0.5)  # load average per CPU until a delta exists
    assert first.memory_total_bytes == 1000 * 1024
    assert first.memory_available_fraction == pytest.approx(0.25)
    assert first.io_pressure == 12.5 and first.memory_pressure == 0.0 and first.cpu_pressure is None
    (proc / "stat").write_text("cpu  250 0 250 900 0 0 0 0 0 0\n")
    assert sampler.sample() is first  # cached within the minimum interval
    clock.advance(5)
    second = sampler.sample()
    assert second.cpu_busy_fraction == pytest.approx(300 / 400)
    assert second.usable


def test_sampler_falls_back_to_cgroup_memory_and_reports_unusable_when_empty(tmp_path):
    proc = tmp_path / "proc"
    write_proc(proc, stat="garbage\n", loadavg="not-a-number\n")
    cgroup = tmp_path / "cg"
    cgroup.mkdir()
    (cgroup / "memory.max").write_text("1000\n")
    (cgroup / "memory.current").write_text("400\n")
    metrics = HostMetricsSampler(proc_root=proc, cgroup_root=cgroup, cpu_count=2).sample()
    assert (metrics.memory_total_bytes, metrics.memory_available_bytes) == (1000, 600)
    (cgroup / "memory.max").write_text("max\n")
    empty = HostMetricsSampler(proc_root=tmp_path / "missing", cgroup_root=cgroup).sample()
    assert not empty.usable
    assert empty.as_dict()["memory_available_fraction"] is None


def test_read_pressure_handles_missing_and_malformed_files(tmp_path):
    assert read_pressure(tmp_path, "io") is None
    (tmp_path / "pressure").mkdir()
    (tmp_path / "pressure" / "io").write_text("some avg10=abc\n")
    assert read_pressure(tmp_path, "io") is None


# -- engine wiring and metrics -------------------------------------------------------------------


class FakeConnection:
    open_connections = 12

    def __init__(self):
        self.queries = []

    def execute(self, sql, params=None):
        self.queries.append(sql)
        if "FROM public.scans" in sql:
            rows = [{"status": "running", "n": 2}, {"status": "queued", "n": 3}]
        elif "step_metadata" in sql:
            rows = [{"scan_id": 7, "n": 4}]
        elif "post_process_metadata" in sql:
            rows = []
        elif "pg_stat_activity" in sql:
            return SimpleNamespace(fetchone=lambda: {"n": self.open_connections, "max": 100})
        else:
            rows = [
                {"assessment_id": 3, "stage": "validation", "status": "pending", "n": 10},
                {"assessment_id": 3, "stage": "validation", "status": "running", "n": 2},
            ]
        return SimpleNamespace(fetchall=lambda: rows)

    def commit(self):
        pass

    def rollback(self):
        pass


class FakeDb:
    @contextmanager
    def connect(self):
        yield FakeConnection()


class FakeWorker:
    def __init__(self, tmp_path):
        self.config = SimpleNamespace(data_dir=str(tmp_path))
        self.db = FakeDb()
        self._scan_scheduler_lock = threading.Lock()
        self._scan_allocations = {7: 2, 9: 0}

    def _scheduler_state(self):
        return self._scan_scheduler_lock

    def runtime_memory_capacity(self):
        return SimpleNamespace(effective_workers=6)

    def runtime_min_free_storage_bytes(self):
        return 0


def test_engine_concurrency_emits_structured_metrics_and_status_file(tmp_path, caplog):
    worker = FakeWorker(tmp_path)
    engine = EngineConcurrency(
        worker,
        assessment_maximum=lambda: 2,
        sampler=FakeSampler(cpu_busy_fraction=0.4, memory_total_bytes=10, memory_available_bytes=5),
    )
    with engine.assessment_unit(3):
        caplog.set_level("INFO", logger="open_kritt_engine.concurrency")
        payload = engine.emit()
    assert payload["mode"] == "fixed"
    assert payload["pools"]["runners"]["target"] == 6
    assert payload["pools"]["assessment"]["target"] == 2
    assert payload["engine_running_units"] == {"scans": {"7": 2}, "assessments": {"3": 1}}
    assert payload["queue"]["scans_by_status"] == {"running": 2, "queued": 3}
    assert payload["queue"]["running_step_jobs_by_scan"] == {"7": 4}
    assert payload["queue"]["assessment_jobs"] == {"3": {"stage": "validation", "pending": 10, "running": 2}}
    assert payload["host"]["cpu_utilization"] == 0.4
    status = json.loads((tmp_path / "concurrency-status.json").read_text())
    assert status["pools"]["runners"]["pool"] == "runners"
    assert any(record.message.startswith("concurrency_metrics {") for record in caplog.records)


def test_status_file_is_replaced_atomically(tmp_path):
    path = tmp_path / "concurrency-status.json"
    write_status_file(path, {"a": 1})
    write_status_file(path, {"a": 2})
    assert json.loads(path.read_text()) == {"a": 2}
    assert not (tmp_path / "concurrency-status.json.tmp").exists()


def test_queue_errors_do_not_break_metrics(tmp_path):
    worker = FakeWorker(tmp_path)

    class BrokenDb:
        @contextmanager
        def connect(self):
            raise OSError("database down")
            yield

    worker.db = BrokenDb()
    engine = EngineConcurrency(worker, assessment_maximum=lambda: 1, sampler=FakeSampler())
    assert engine.collect()["queue"] == {"error": "OSError"}


# -- worker hook integration ------------------------------------------------------------------


class HookWorker(FakeWorker):
    def __init__(self, tmp_path, scan_results):
        super().__init__(tmp_path)
        self.scan_results = list(scan_results)
        self.scan_calls = 0

    def run_scan_once(self, *, worker_id):
        self.scan_calls += 1
        return self.scan_results.pop(0) if self.scan_results else False

    def _worker_can_pick_job(self, worker_id):
        return True

    def _memory_allows_new_runner(self):
        return True

    def runtime_ignore_low_storage(self):
        return True

    def _harness_for_model_selection(self, selection):
        raise AssertionError("not used")


def hook_scheduler(tmp_path, worker, settings, *, assessment_maximum=4):
    from open_kritt_engine.assessments.worker_hook import AssessmentScheduler

    engine = EngineConcurrency(
        worker, assessment_maximum=lambda: assessment_maximum, sampler=FakeSampler(cpu_busy_fraction=0.2)
    )
    engine.runners.settings_provider = lambda: settings
    engine.assessment.settings_provider = lambda: settings

    class Store:
        @contextmanager
        def connect(self):
            yield SimpleNamespace(commit=lambda: None)

        def next_assessment_ids(self, conn, *, exclude, limit):
            return [1]

    class Processor:
        def process_once(self, assessment, harness_for_selection):
            return True

    return AssessmentScheduler(worker, store=Store(), processor=Processor(), concurrency=engine)


def test_fixed_mode_hook_runs_every_scan_unit(tmp_path):
    worker = HookWorker(tmp_path, [True, True, True])
    hook = hook_scheduler(tmp_path, worker, AdaptiveSettings(mode="fixed"))
    assert [hook.run_scan_once(1) for _ in range(3)] == [True, True, True]
    assert worker.scan_calls == 3
    assert hook.concurrency.runners.snapshot()["completed_total"] == 3


def test_adaptive_hook_refuses_scan_units_above_the_target(tmp_path):
    worker = HookWorker(tmp_path, [True])
    hook = hook_scheduler(tmp_path, worker, adaptive(initial=1, minimum=1))
    controller = hook.concurrency.runners
    assert controller.target() == 1
    assert controller.try_acquire()  # another thread holds the only slot
    assert hook.run_scan_once(2) is False
    assert worker.scan_calls == 0
    controller.release(did_work=False)
    assert hook.run_scan_once(2) is True
    assert worker.scan_calls == 1


def test_adaptive_assessment_capacity_follows_the_controller(tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_ASSESSMENT_WORKERS", "4")
    worker = HookWorker(tmp_path, [])
    hook = hook_scheduler(tmp_path, worker, adaptive(initial=2, minimum=1))
    assert hook.capacity() == 2
    assert hook._acquire() and hook._acquire()
    assert not hook._acquire()
    assert hook.concurrency.assessment.snapshot()["running"] == 2
    hook._release(did_work=True, duration_seconds=30.0)
    hook._release()
    assert hook.run_once(1) is True
    snapshot = hook.concurrency.assessment.snapshot()
    assert snapshot["running"] == 0 and snapshot["completed_total"] == 2


def test_assessment_capacity_zero_stays_disabled_in_adaptive_mode(tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_ASSESSMENT_WORKERS", "0")
    hook = hook_scheduler(tmp_path, HookWorker(tmp_path, []), adaptive(), assessment_maximum=0)
    assert hook.capacity() == 0
    assert hook.run_once(1) is False


def test_default_settings_slow_start_at_the_minimum_and_ramp_one_step_at_a_time():
    ctl, _holder, clock = controller(adaptive(initial=0, minimum=2), maximum=40)
    assert ctl.target() == 2
    targets = []
    for _ in range(5):
        busy = saturate(ctl)
        targets.append(step(ctl, clock))
        drain(ctl, busy)
    assert targets == [3, 4, 5, 6, 7]
    defaults = AdaptiveSettings()
    assert (defaults.mode, defaults.minimum, defaults.initial) == ("fixed", 2, 0)


def test_engine_container_pressure_lowers_the_target():
    for values in (
        {"cpu_busy_fraction": 0.1, "engine_cpu_pressure": 40.0},
        {"cpu_busy_fraction": 0.1, "engine_memory_used_fraction": 0.95},
    ):
        ctl, _holder, clock = controller(sampler=FakeSampler(**values))
        ctl.target()
        assert step(ctl, clock) == 3
        assert any("engine container" in reason for reason in ctl.snapshot()["reasons"])


def test_sampler_reads_the_engine_cgroup(tmp_path):
    proc = tmp_path / "proc"
    write_proc(proc, stat="cpu  1 1 1 1 0 0 0 0\n")
    cgroup = tmp_path / "cg"
    cgroup.mkdir()
    (cgroup / "memory.max").write_text("1000\n")
    (cgroup / "memory.current").write_text("900\n")
    (cgroup / "cpu.pressure").write_text("some avg10=33.00 avg60=0 avg300=0 total=0\n")
    metrics = HostMetricsSampler(proc_root=proc, cgroup_root=cgroup, cpu_count=1).sample()
    assert metrics.engine_cpu_pressure == 33.0
    assert metrics.engine_memory_used_fraction == pytest.approx(0.9)
    assert metrics.engine_memory_pressure is None


def test_database_connections_near_the_limit_block_growth(tmp_path):
    worker = FakeWorker(tmp_path)
    engine = EngineConcurrency(worker, assessment_maximum=lambda: 1, sampler=FakeSampler(cpu_busy_fraction=0.1))
    engine.runners.settings_provider = lambda: adaptive(initial=2, minimum=1)
    clock = Clock()
    engine.runners.clock = clock
    FakeConnection.open_connections = 90
    try:
        assert engine.runners.target() == 2
        saturate(engine.runners)
        clock.advance(10)
        engine.runners.update()
        assert engine.runners.target() == 2
        assert any("database connections 90/100" in r for r in engine.runners.snapshot()["reasons"])
    finally:
        FakeConnection.open_connections = 12
    assert engine.collect()["database_connections"] == {"open": 90, "max": 100}


def test_scan_and_assessment_units_share_one_host_wide_budget(tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_ASSESSMENT_WORKERS", "4")
    worker = HookWorker(tmp_path, [True])
    hook = hook_scheduler(tmp_path, worker, adaptive(initial=2, minimum=1))
    runners = hook.concurrency.runners
    assert runners.target() == 2
    assert runners.try_acquire() and runners.try_acquire()  # two scan units are running
    assert hook.run_once(1) is False  # the assessment unit waits for the shared budget
    assert hook._in_use == 0
    assert hook.concurrency.assessment.snapshot()["running"] == 0
    runners.release(did_work=False)
    assert hook.run_once(1) is True
    assert runners.snapshot()["running"] == 1


def test_engine_concurrency_reports_provider_account_gates(tmp_path, monkeypatch):
    from open_kritt_engine import workspace as workspace_module

    monkeypatch.setattr(workspace_module, "_PROVIDER_ACCOUNT_GATES", {})
    worker = FakeWorker(tmp_path)
    engine = EngineConcurrency(worker, assessment_maximum=lambda: 1, sampler=FakeSampler())
    with workspace_module.provider_account_lease("claude", str(tmp_path / "home"), data_dir=str(tmp_path)):
        payload = engine.collect(include_queue=False)
    assert payload["provider_account_gates"][0]["account"] == "claude-1"
    assert payload["provider_account_gates"][0]["active"] == 1
