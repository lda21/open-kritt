import json
import threading
import time
from types import SimpleNamespace

import pytest
from test_adaptive_concurrency import FakeSampler, FakeWorker

from open_kritt_engine import workspace
from open_kritt_engine.concurrency_monitor import EngineConcurrency
from open_kritt_engine.operations_metrics import (
    ScanWorkRegistry,
    StatusHistory,
    bottleneck,
    build_estimates,
    describe_scan_work,
    estimate_eta,
    history_sample,
    record_scan_work,
)

# -- bottleneck ---------------------------------------------------------------------------------


def pool(**changes):
    base = {
        "pool": "runners",
        "mode": "fixed",
        "state": "fixed",
        "reasons": [],
        "target": 8,
        "minimum": 2,
        "maximum": 8,
        "running": 0,
        "waiting": 0,
        "jobs_per_minute": 0.0,
        "throttle_events_by_kind": {},
        "backoff_active": False,
        "backoff_remaining_seconds": 0.0,
    }
    base.update(changes)
    return base


def status(*, runners=None, assessment=None, queue=None, scan_work=None, accounts=None, limits=None, units=None):
    return {
        "pools": {
            "runners": pool(**(runners or {})),
            "assessment": pool(pool="assessment", target=2, maximum=2, **(assessment or {})),
        },
        "queue": queue or {},
        "scan_work": scan_work or {},
        "provider_accounts": accounts or {"limit_per_account": 15, "waiting": 0},
        "limits": {
            "worker_count": 8,
            "memory_capacity_workers": 8,
            "max_concurrent_scans": 2,
            "max_workers_per_scan": 0,
            "assessment_workers": 2,
            "min_free_storage_gb": 20.0,
            "adaptive": {
                "interval_seconds": 30.0,
                "cpu_high_percent": 90.0,
                "cpu_low_percent": 75.0,
                "memory_low_percent": 10.0,
                "pressure_high_percent": 20.0,
                "throttle_cooldown_seconds": 300.0,
                "db_connections_high_percent": 80.0,
            },
            **(limits or {}),
        },
        "engine_running_units": units or {"scans": {}, "assessments": {}},
    }


WAITING = {"scan_work": {"7": {"pending_jobs": 5}}}


def test_bottleneck_idle_and_no_waiting_work():
    assert bottleneck(status())["code"] == "no_queued_work"
    result = bottleneck(status(runners={"running": 3}))
    assert result["code"] == "no_waiting_work"
    assert result["limit"] is None


def test_bottleneck_provider_throttling_comes_first():
    result = bottleneck(
        status(
            runners={
                "running": 8,
                "backoff_active": True,
                "backoff_remaining_seconds": 42.4,
                "throttle_events_by_kind": {"rate_limited": 3},
                "state": "pressure",
                "reasons": ["memory available 5% < 10%"],
            },
            accounts={"limit_per_account": 4, "waiting": 2},
            **WAITING,
        )
    )
    assert result["code"] == "provider_throttling"
    assert result["summary"] == "Provider throttling (backing off, 42 s left)"
    assert result["limit"] == {"name": "ENGINE_ADAPTIVE_THROTTLE_COOLDOWN_SECONDS", "value": 300.0}


def test_bottleneck_rate_limited_scans_without_other_demand():
    result = bottleneck(status(queue={"scans_by_status": {"rate_limited": 2}}))
    assert result["code"] == "provider_throttling"


def test_bottleneck_per_account_gate_is_detected():
    result = bottleneck(
        status(
            runners={"running": 6},
            accounts={"limit_per_account": 4, "waiting": 2, "accounts_in_use": 1, "accounts_at_limit": 1},
        )
    )
    assert result["code"] == "provider_account_limit"
    assert result["summary"] == "Per-account provider limit reached"
    assert result["limit"] == {"name": "ENGINE_WORKERS_PER_ACCOUNT", "value": 4}
    assert "2 job(s) wait" in result["detail"]


@pytest.mark.parametrize(
    ("state", "reason", "code", "setting", "value"),
    [
        ("pressure", "memory available 5% < 10%", "host_memory", "ENGINE_ADAPTIVE_MEMORY_LOW_PERCENT", 10.0),
        ("pressure", "memory stall 31.0%", "host_memory", "ENGINE_ADAPTIVE_PRESSURE_HIGH_PERCENT", 20.0),
        ("pressure", "cpu 97% >= 90%", "host_cpu", "ENGINE_ADAPTIVE_CPU_HIGH_PERCENT", 90.0),
        ("holding", "cpu 80% >= 75%", "host_cpu", "ENGINE_ADAPTIVE_CPU_LOW_PERCENT", 75.0),
        ("pressure", "io stall 40.0%", "disk_io", "ENGINE_ADAPTIVE_PRESSURE_HIGH_PERCENT", 20.0),
        (
            "pressure",
            "engine container memory stall 25.0%",
            "engine_container",
            "ENGINE_ADAPTIVE_PRESSURE_HIGH_PERCENT",
            20.0,
        ),
        (
            "pressure",
            "engine container memory 93% of its limit",
            "engine_container",
            "engine container memory limit",
            "90% used",
        ),
        ("holding", "free disk close to the configured floor", "disk_space", "ENGINE_MIN_FREE_STORAGE_GB", 20.0),
        (
            "holding",
            "database connections 85/100",
            "database_connections",
            "ENGINE_ADAPTIVE_DB_CONNECTIONS_HIGH_PERCENT",
            80.0,
        ),
        ("holding", "job latency rising", "job_latency", None, None),
    ],
)
def test_bottleneck_host_and_engine_signals(state, reason, code, setting, value):
    result = bottleneck(
        status(runners={"mode": "adaptive", "state": state, "reasons": [reason], "target": 4, "running": 4}, **WAITING)
    )
    assert result["code"] == code
    assert result["limit"] == ({"name": setting, "value": value} if setting else None)
    assert reason in result["detail"]


def test_bottleneck_memory_outranks_cpu_in_one_interval():
    result = bottleneck(
        status(
            runners={"state": "pressure", "reasons": ["cpu 97% >= 90%", "memory available 3% < 10%"], "running": 4},
            **WAITING,
        )
    )
    assert result["code"] == "host_memory"


def test_bottleneck_configured_maximum_names_the_memory_budget():
    plain = bottleneck(status(runners={"running": 8}, **WAITING))
    assert plain["code"] == "configured_maximum"
    assert plain["limit"] == {"name": "ENGINE_WORKER_COUNT", "value": 8}
    budget = bottleneck(
        status(
            runners={"running": 6, "maximum": 6, "target": 6},
            limits={"worker_count": 16, "memory_capacity_workers": 6},
            **WAITING,
        )
    )
    assert budget["limit"] == {"name": "memory budget", "value": 6}
    assert "ENGINE_WORKER_COUNT 16" in budget["detail"]


def test_bottleneck_ramping_up_and_fallback():
    ramp = bottleneck(status(runners={"mode": "adaptive", "state": "growing", "target": 3, "running": 3}, **WAITING))
    assert ramp["code"] == "ramping_up"
    assert ramp["limit"] == {"name": "ENGINE_ADAPTIVE_INTERVAL_SECONDS", "value": 30.0}
    fallback = bottleneck(status(runners={"mode": "adaptive", "state": "fallback_no_metrics", "running": 2}, **WAITING))
    assert fallback["code"] == "host_metrics_unavailable"


def test_bottleneck_scheduling_caps():
    per_scan = bottleneck(
        status(
            runners={"running": 2},
            limits={"max_workers_per_scan": 2},
            units={"scans": {"7": 2}, "assessments": {}},
            **WAITING,
        )
    )
    assert per_scan["code"] == "per_scan_cap"
    assert per_scan["limit"] == {"name": "ENGINE_MAX_WORKERS_PER_SCAN", "value": 2}
    scans = bottleneck(
        status(runners={"running": 2}, queue={"scans_by_status": {"running": 2, "queued": 3}}, **WAITING)
    )
    assert scans["code"] == "concurrent_scan_limit"
    assert scans["limit"] == {"name": "ENGINE_MAX_CONCURRENT_SCANS", "value": 2}
    assessment = bottleneck(
        status(
            runners={"running": 2},
            assessment={"running": 2},
            queue={"assessment_jobs": {"3": {"stage": "validation", "pending": 4, "running": 2}}},
        )
    )
    assert assessment["code"] == "assessment_cap"
    assert bottleneck(status(runners={"running": 2}, **WAITING))["code"] == "none"


def test_bottleneck_tolerates_an_empty_payload():
    assert bottleneck({})["code"] == "no_queued_work"


# -- estimates ----------------------------------------------------------------------------------


def test_eta_divides_remaining_jobs_by_recent_throughput():
    estimate = estimate_eta(remaining_jobs=30, completions=20, window_seconds=600)
    assert estimate["jobs_per_minute"] == 2.0
    assert estimate["eta_seconds"] == 900.0
    assert estimate["eta_low_seconds"] < 900.0 < estimate["eta_high_seconds"]
    assert estimate["basis"] == "30 jobs remaining ÷ 2.00 jobs/min over the last 10 min"
    assert estimate["unknown_reason"] is None


def test_eta_zero_remaining_is_done_and_unknown_remaining_has_no_number():
    assert estimate_eta(remaining_jobs=0, completions=0, window_seconds=600)["eta_seconds"] == 0.0
    unknown = estimate_eta(remaining_jobs=None, completions=50, window_seconds=600, unknown_reason="not enumerated")
    assert unknown["eta_seconds"] is None
    assert unknown["known_work_eta_seconds"] is None
    assert unknown["unknown_reason"] == "not enumerated"


def test_eta_needs_completions_and_never_divides_by_zero():
    none = estimate_eta(remaining_jobs=12, completions=0, window_seconds=600)
    assert none["eta_seconds"] is None
    assert none["jobs_per_minute"] == 0.0
    assert "too few completed jobs" in none["unknown_reason"]
    few = estimate_eta(remaining_jobs=12, completions=2, window_seconds=0)
    assert few["eta_seconds"] is None
    assert few["window_minutes"] == 1.0


def test_eta_for_partially_known_work_is_only_a_lower_bound():
    estimate = estimate_eta(
        remaining_jobs=10, completions=10, window_seconds=600, remaining_known=False, unknown_reason="later depths"
    )
    assert estimate["eta_seconds"] is None
    assert estimate["known_work_eta_seconds"] == 600.0
    assert estimate["unknown_reason"] == "later depths"


def test_eta_range_stays_bounded_with_few_samples():
    estimate = estimate_eta(remaining_jobs=10, completions=3, window_seconds=600)
    assert 0 < estimate["eta_low_seconds"] < estimate["eta_seconds"] < estimate["eta_high_seconds"]
    assert estimate["eta_high_seconds"] <= estimate["eta_seconds"] * 10


def step(step_id, depth):
    return SimpleNamespace(id=step_id, depth=depth)


def job(step_id, depth, repeat_run=1):
    return SimpleNamespace(step=step(step_id, depth), depth=depth, state=SimpleNamespace(repeat_run=repeat_run))


WORKFLOW = SimpleNamespace(steps=(step(1, 0), step(2, 1)))


def test_scan_work_is_known_only_at_the_last_depth():
    early = describe_scan_work(phase="running", workflow=WORKFLOW, jobs=[job(1, 0), job(1, 0)])
    assert early["pending_jobs"] == 2
    assert early["remaining_known"] is False
    assert "later workflow depths" in early["unknown_reason"]
    running_earlier = describe_scan_work(
        phase="running",
        workflow=WORKFLOW,
        jobs=[job(2, 1)],
        claimed={(1, 0, None, 1), (1, 5, None, 1)},
        completed={(1, 0, None, 1)},
    )
    assert running_earlier["running_depths"] == [0]
    assert running_earlier["remaining_known"] is False
    last = describe_scan_work(phase="running", workflow=WORKFLOW, jobs=[job(2, 1)] * 3)
    assert last["remaining_known"] is True
    assert last["scope"] == "workflow phase"
    repeats = describe_scan_work(
        phase="running", workflow=WORKFLOW, scan={"configuration": {"repeat_runs": 3}}, jobs=[job(2, 1)]
    )
    assert repeats["remaining_known"] is False
    post = describe_scan_work(phase="post_processing")
    assert post["pending_jobs"] is None and post["remaining_known"] is False


def test_record_scan_work_never_raises_and_expires_inactive_scans():
    registry = ScanWorkRegistry(clock=lambda: 100.0)
    record_scan_work(1, phase="running", workflow=object(), jobs=[object()], registry=registry)
    record_scan_work(2, phase="running", workflow=WORKFLOW, jobs=[job(2, 1)], registry=registry)
    record_scan_work(3, phase="running", workflow=WORKFLOW, jobs=None, claimed=object(), registry=registry)
    snapshot = registry.snapshot([2])
    assert list(snapshot) == ["2"]
    assert snapshot["2"]["recorded_seconds_ago"] == 0.0
    assert registry.snapshot([]) == {}
    assert registry.snapshot() == {}


def test_build_estimates_overall_is_unknown_when_any_part_is_unknown():
    known = build_estimates(
        scan_work={"7": {"phase": "workflow", "pending_jobs": 8, "remaining_known": True, "scope": "workflow phase"}},
        scan_jobs={"7": {"running_step": 2, "recent_completed_step": 10, "first_started_seconds_ago": 3000}},
        assessment_jobs={"3": {"stage": "report", "pending": 0, "running": 1, "recent_completed": 5}},
        active_scans={"7": "running"},
    )
    assert known["scans"]["7"]["remaining_jobs"] == 10
    assert known["scans"]["7"]["eta_seconds"] == 600.0
    assert known["assessments"]["3"]["remaining_known"] is True
    assert known["overall"]["remaining_jobs"] == 11
    assert known["overall"]["eta_seconds"] is not None
    assert known["overall"]["jobs_per_minute"] == pytest.approx(1.5)

    partial = build_estimates(
        scan_work={"7": {"phase": "workflow", "pending_jobs": 8, "remaining_known": True}},
        scan_jobs={"7": {"running_step": 2, "recent_completed_step": 10}, "9": {"running": 3, "recent_completed": 4}},
        assessment_jobs={"3": {"stage": "validation", "pending": 20, "running": 2, "recent_completed": 6}},
        active_scans={"7": "running", "9": "post_processing"},
    )
    assert partial["scans"]["9"]["phase"] == "post_processing"
    assert partial["scans"]["9"]["eta_seconds"] is None
    assert partial["assessments"]["3"]["eta_seconds"] is None
    assert partial["assessments"]["3"]["known_work_eta_seconds"] is not None
    assert partial["overall"]["eta_seconds"] is None
    assert partial["overall"]["unknown_reason"] == "2 of 3 running scans or assessments have unknown remaining work"


def test_build_estimates_for_a_scan_the_engine_has_not_scheduled():
    estimates = build_estimates(scan_work={}, scan_jobs={}, assessment_jobs={}, active_scans={"5": "running"})
    assert estimates["scans"]["5"]["remaining_jobs"] is None
    assert estimates["scans"]["5"]["unknown_reason"]
    empty = build_estimates(scan_work={}, scan_jobs={}, assessment_jobs={})
    assert empty["overall"]["eta_seconds"] == 0.0


# -- history and wiring ---------------------------------------------------------------------------


def test_history_is_bounded_and_samples_are_compact():
    history = StatusHistory(maxlen=3)
    for index in range(5):
        history.append({"i": index})
    assert [point["i"] for point in history.points()] == [2, 3, 4]
    sample = history_sample(
        {
            "timestamp": "t",
            "pools": {"runners": pool(running=3, target=4), "assessment": pool(running=1)},
            "host": {
                "cpu_utilization": 0.5,
                "memory_available_fraction": 0.25,
                "io_pressure": 4.0,
                "io_pressure_avg60": 23.5,
                "disk_activity": {"write_ops_per_second": 310.5, "write_mb_per_second": 42.25},
            },
            "bottleneck": {"code": "disk_io", "detail": "io stall 28.0% (lowering the runners target)"},
        }
    )
    assert sample == {
        "timestamp": "t",
        "target": 4,
        "maximum": 8,
        "running": 3,
        "waiting": 0,
        "jobs_per_minute": 0.0,
        "assessment_running": 1,
        "cpu_percent": 50.0,
        "memory_used_percent": 75.0,
        "io_pressure": 4.0,
        "io_pressure_avg60": 23.5,
        "disk_write_ops_per_second": 310.5,
        "disk_write_mb_per_second": 42.25,
        "bottleneck": "disk_io",
    }
    # Points from before the disk figures existed, or a report without a bottleneck.
    assert history_sample({"host": {"disk_activity": None}, "bottleneck": None})["bottleneck"] is None


def test_emit_writes_operations_sections_and_keeps_history_across_restarts(tmp_path, caplog):
    worker = FakeWorker(tmp_path)
    engine = EngineConcurrency(worker, assessment_maximum=lambda: 2, sampler=FakeSampler(cpu_busy_fraction=0.4))
    caplog.set_level("INFO", logger="open_kritt_engine.concurrency")
    engine.emit()
    engine.emit()
    saved = json.loads((tmp_path / "concurrency-status.json").read_text())
    assert saved["bottleneck"]["code"]
    assert "overall" in saved["estimates"]
    assert saved["limits"]["adaptive"]["cpu_high_percent"] == 90.0
    assert saved["provider_accounts"]["limit_per_account"] == 15
    assert saved["interval_seconds"] == 60.0
    assert len(saved["history"]) == 2
    assert set(saved["host"]["disk_activity"]) >= {"available", "write_ops_per_second", "write_mb_per_second"}
    assert saved["limits"]["disk_provisioned_iops"] is None
    assert saved["history"][-1]["bottleneck"] == saved["bottleneck"]["code"]
    log_lines = [record.message for record in caplog.records if record.message.startswith("concurrency_metrics")]
    assert log_lines and all('"history"' not in line for line in log_lines)

    restarted = EngineConcurrency(worker, assessment_maximum=lambda: 2, sampler=FakeSampler(cpu_busy_fraction=0.4))
    restarted.emit()
    assert len(json.loads((tmp_path / "concurrency-status.json").read_text())["history"]) == 3


def test_provisioned_disk_figures_are_reported_as_limits_when_set(tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_DISK_PROVISIONED_IOPS", "3000")
    monkeypatch.setenv("ENGINE_DISK_PROVISIONED_THROUGHPUT_MB", "125")
    worker = FakeWorker(tmp_path)
    engine = EngineConcurrency(worker, assessment_maximum=lambda: 2, sampler=FakeSampler(cpu_busy_fraction=0.4))
    limits = engine.collect(include_queue=False)["limits"]
    assert (limits["disk_provisioned_iops"], limits["disk_provisioned_throughput_mb"]) == (3000.0, 125.0)
    monkeypatch.setenv("ENGINE_DISK_PROVISIONED_IOPS", "not-a-number")
    monkeypatch.setenv("ENGINE_DISK_PROVISIONED_THROUGHPUT_MB", "0")
    limits = engine.collect(include_queue=False)["limits"]
    assert (limits["disk_provisioned_iops"], limits["disk_provisioned_throughput_mb"]) == (None, None)


def test_account_gate_counts_waiting_jobs_without_identifiers(monkeypatch, tmp_path):
    monkeypatch.setenv("ENGINE_WORKERS_PER_ACCOUNT", "1")
    monkeypatch.setattr(workspace, "_PROVIDER_ACCOUNT_GATES", {})
    home = str(tmp_path / "secret-home" / "user@example.com")
    entered = threading.Event()
    release = threading.Event()

    def hold():
        with workspace.provider_account_lease("claude", home):
            entered.set()
            release.wait(5)

    def wait_for_slot():
        with workspace.provider_account_lease("claude", home):
            pass

    holder = threading.Thread(target=hold)
    holder.start()
    assert entered.wait(5)
    waiter = threading.Thread(target=wait_for_slot)
    waiter.start()
    deadline = time.monotonic() + 5
    while workspace.provider_account_gate_stats()["waiting"] < 1 and time.monotonic() < deadline:
        time.sleep(0.01)
    stats = workspace.provider_account_gate_stats()
    assert stats["limit_per_account"] == 1
    assert stats["active"] == 1 and stats["waiting"] == 1
    assert stats["accounts_in_use"] == 1 and stats["accounts_at_limit"] == 1
    assert stats["by_provider"]["claude"]["waiting"] == 1
    assert "secret-home" not in json.dumps(stats) and "@" not in json.dumps(stats)
    release.set()
    holder.join(5)
    waiter.join(5)
    assert workspace.provider_account_gate_stats()["waiting"] == 0
