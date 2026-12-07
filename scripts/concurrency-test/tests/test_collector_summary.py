from loadtest.collector import Collector, is_refusal, is_throttle, remaining_work, summarize_items
from loadtest.summary import adaptive_analysis, fairness, summarize_window, throttle_bursts

from .fakes import Clock, FakeApi, FakeContainers, FakePsql


class Host:
    def sample(self):
        return {"cpu_pct": 50.0, "mem_total": 100, "mem_available": 40, "disk_free": 10**12, "disk": {}, "psi": {}}


def test_throttle_and_refusal_classification():
    assert is_throttle({"event": "attempt_finished", "outcome": "rate_limited", "error_code": "account_quota_limited"})
    assert is_throttle({"event": "attempt_finished", "outcome": "failed", "error_code": "provider_throttled"})
    assert not is_throttle({"event": "attempt_started"})
    assert is_refusal({"event": "attempt_finished", "outcome": "blocked", "error_code": "cyber_safety_blocked"})
    assert is_refusal({"event": "attempt_finished", "outcome": "rejected", "refusal_detected": "true"})
    assert not is_refusal({"event": "attempt_finished", "outcome": "succeeded", "refusal_detected": "true"})
    assert not is_refusal({"event": "attempt_finished", "outcome": "rate_limited"})


def test_item_summary_and_remaining_work():
    items = summarize_items(
        [
            {
                "item_type": "scan",
                "item_id": 1,
                "status": "running",
                "running_steps": 2,
                "running_post": 1,
                "deferrals": "0",
            },
            {
                "item_type": "scan",
                "item_id": 2,
                "status": "rate_limited",
                "running_steps": 0,
                "running_post": 0,
                "deferrals": "3",
            },
            {
                "item_type": "assessment",
                "item_id": 5,
                "status": "running",
                "running_steps": 0,
                "running_post": 0,
                "pending_ready": 4,
                "deferrals": "2",
            },
        ]
    )
    assert items["scan:1"]["running"] == 3 and items["scan:1"]["has_queued_work"]
    assert not items["scan:2"]["has_queued_work"] and items["scan:2"]["deferrals"] == 3
    assert items["assessment:5"]["has_queued_work"]
    assert remaining_work(items)
    assert not remaining_work({"scan:1": {"status": "completed"}, "assessment:5": {"status": "failed"}})


def test_collector_dedupes_finished_jobs_and_follows_the_audit_cursor():
    finished_rows = [
        {
            "job_table": "step",
            "id": 1,
            "status": "completed",
            "run_time_ms": 1000.0,
            "finished_at": "2026-12-07 10:00:10+00",
            "item_type": "scan",
            "item_id": 1,
        },
        {
            "job_table": "assessment_job",
            "id": 7,
            "status": "completed",
            "run_time_ms": 2000.0,
            "finished_at": "2026-12-07 10:00:20+00",
            "item_type": "assessment",
            "item_id": 5,
        },
    ]
    audit_rows = [
        {"id": 11, "event": "attempt_finished", "outcome": "rate_limited", "error_code": "rate_limited"},
        {"id": 12, "event": "attempt_finished", "outcome": "blocked", "error_code": "cyber_safety_blocked"},
        {"id": 13, "event": "job_finished", "status": "failed"},
    ]
    seen_cursors = []

    def audit(sql):
        seen_cursors.append(sql.split("e.id > ")[1].split()[0])
        return audit_rows if len(seen_cursors) == 1 else []

    psql = FakePsql(
        {
            "max_connections": [
                {
                    "db_now": "2026-12-07 10:00:00+00",
                    "max_connections": 100,
                    "audit_max_id": 10,
                    "total_backends": 12,
                    "activity": [
                        {"app": "(none)", "state": "idle", "n": 8},
                        {"app": "prisma", "state": "active", "n": 2},
                    ],
                }
            ],
            "SELECT 'scan'::text AS item_type, s.id": [
                {"item_type": "scan", "item_id": 1, "status": "running", "running_steps": 3, "running_post": 0}
            ],
            "'step'::text AS job_table": finished_rows,
            "FROM workflows.job_audit_events e": audit,
        }
    )
    events = []
    collector = Collector(
        psql=psql,
        api=FakeApi(status={"available": True, "status": {"pools": {"runners": {"target": 4}}}}),
        host=Host(),
        containers=FakeContainers(),
        scan_ids=[1],
        assessment_ids=[5],
        clock=Clock(),
        emit_event=events.append,
        log=lambda m: None,
    )
    collector.start(runner_poll_interval=0)
    first = collector.tick({"phase": "levels", "level": 4})
    second = collector.tick({"phase": "levels", "level": 4})
    assert len(first["new_finished"]) == 2 and second["new_finished"] == []
    assert seen_cursors == ["10", "13"]
    assert first["new_throttles"] == [{"kind": "rate_limited", "id": 11}]
    assert first["new_refusals"] == [{"id": 12, "code": "cyber_safety_blocked"}]
    assert first["new_job_finished"] == [{"status": "failed", "job_kind": None}]
    assert first["db"]["connections"] == 10 and first["db"]["connections_pct"] == 10.0
    assert first["running_units"] == 3 and first["engine"]["runners"]["target"] == 4
    assert collector.finished_cursor > "2026-12-07T10:00:00"
    assert any(e["type"] == "job_finished" for e in events)


def test_collector_survives_failing_sources():
    class Broken(FakePsql):
        def query(self, sql):
            if "max_connections" in sql and self.queries:
                raise RuntimeError("db down")
            self.queries.append(sql)
            return [{"db_now": "2026-12-07 10:00:00+00", "audit_max_id": 0}] if "max_connections" in sql else []

    logs = []
    collector = Collector(
        psql=Broken(),
        api=FakeApi(status=RuntimeError("api down")),
        host=Host(),
        containers=FakeContainers(),
        scan_ids=[1],
        assessment_ids=[],
        clock=Clock(),
        log=logs.append,
    )
    collector.start(runner_poll_interval=0)
    sample = collector.tick({})
    assert sample["db"] == {} and sample["engine"] is None
    assert set(collector.errors) >= {"db_overview", "concurrency_status"}


def _sample(t, items, **extra):
    return {"t": t, "items": items, **extra}


def test_fairness_starvation_and_ready_wait():
    samples = [
        _sample(0, {"a": {"running": 2, "has_queued_work": True}, "b": {"running": 0, "has_queued_work": True}}),
        _sample(60, {"a": {"running": 2, "has_queued_work": True}, "b": {"running": 0, "has_queued_work": True}}),
        _sample(
            120,
            {
                "a": {"running": 1, "has_queued_work": True},
                "b": {"running": 1, "has_queued_work": True, "oldest_ready_at": "2026-12-07 10:00:00+00"},
            },
            db_now="2026-12-07 10:01:30+00",
        ),
    ]
    result = fairness(samples, phase_start_epoch=None)
    assert result["longest_zero_running_with_queued_work_seconds"] == {"a": 0.0, "b": 120.0}
    assert result["longest_starvation_seconds"] == 120.0
    assert result["max_ready_job_wait_seconds"] == 90.0
    assert result["mean_running_with_demand"] == {"a": 5 / 3, "b": 1 / 3}
    assert 0.5 < result["jain_index"] < 0.75


def test_throttle_bursts_and_recovery():
    audit = [
        {"event": "attempt_finished", "outcome": "rate_limited", "created_at": "2026-12-07 10:00:00+00"},
        {"event": "attempt_finished", "outcome": "rate_limited", "created_at": "2026-12-07 10:00:30+00"},
        {"event": "attempt_finished", "outcome": "succeeded", "created_at": "2026-12-07 10:02:00+00"},
        {"event": "attempt_finished", "outcome": "rate_limited", "created_at": "2026-12-07 10:10:00+00"},
    ]
    bursts = throttle_bursts(audit, [])
    assert [b["events"] for b in bursts] == [2, 1]
    assert bursts[0]["recover_seconds"] == 120.0 and bursts[1]["recover_seconds"] is None


def test_summarize_window_throughput_and_durations():
    samples = [
        _sample(
            t,
            {"a": {"running": 4, "has_queued_work": True, "deferrals": d}},
            running_units=4,
            host={"cpu_pct": c, "mem_total": 100, "mem_available": m},
            db={"connections_pct": 10.0, "connections": 5},
            engine={"runners": {"backoff_active": t == 60, "throttle_events_by_kind": {"rate_limited": k}}},
        )
        for t, c, m, d, k in [(0, 10, 50, 0, 1), (60, 30, 40, 1, 2), (120, 20, 45, 2, 2)]
    ]
    finished = [{"status": "completed", "run_time_ms": ms, "observed_at": 60} for ms in (10_000, 20_000, 30_000)]
    finished.append({"status": "failed", "run_time_ms": 5000, "observed_at": 60})
    result = summarize_window(samples=samples, finished=finished, audit=[], runners=[], start=0, end=120)
    assert result["completed_jobs"] == 3 and result["throughput_jobs_per_min"] == 1.5
    assert result["job_duration_seconds"]["p50"] == 20.0
    assert result["mem_available_fraction_min"] == 0.4
    assert result["rate_limit_deferrals"] == 2 and result["backoff_seconds"] == 60
    assert result["engine_throttles_by_kind"] == {"rate_limited": 1}
    assert result["finished_by_status"] == {"completed": 3, "failed": 1}


def test_adaptive_analysis_ramp_reaction_and_gate():
    def s(t, target, active=3, peak=5, limit=15):
        return {
            "t": t,
            "engine": {
                "runners": {"target": target, "state": "growing", "reasons": []},
                "gates": [{"account": "codex-1", "active": active, "peak": peak, "limit": limit}],
            },
        }

    samples = [s(0, 2), s(30, 3), s(60, 4), s(90, 2), s(120, 3), s(150, 4)]
    result = adaptive_analysis(samples, 4, throttle_times=[70])
    assert result["ramp_to_max_seconds"] == 60
    assert result["throttle_reactions"][0]["reaction_seconds"] == 20
    assert result["throttle_reactions"][0]["recover_seconds"] == 80
    assert result["gate_ok"] is True
    bad = adaptive_analysis([s(0, 2, active=16, peak=16)], 4, [])
    assert bad["gate_ok"] is False and bad["gate_violations"]
