"""Offline tests for claude-guard.py: a fake API, database and clock drive the guard loop."""

import importlib.util
import json
from pathlib import Path

import pytest

GUARD = Path(__file__).with_name("claude-guard.py")


def load():
    spec = importlib.util.spec_from_file_location("claude_guard", GUARD)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class World:
    """Fake run, jobs and quota. `script` maps a loop number to a mutation."""

    def __init__(self, kind="scan", status="running"):
        self.kind = kind
        self.status = status
        self.five, self.week = 10.0, 10.0
        self.week_reset = "2026-12-14T07:00:00+00:00"
        self.models = {"claude-mythos-5-2": 3}
        self.missing = 0
        self.fallback = 0
        self.failed = []
        self.patches = []
        self.clock = 1_000_000.0
        self.loops = 0
        self.script = {}
        self.quota_error = False

    # API
    def get(self, path):
        if path.startswith("/accounts"):
            if self.quota_error:
                raise OSError("usage endpoint down")
            return {"providers": [{"id": "claude", "accounts": [{"rateLimits": {
                "primary": {"usedPercent": self.five, "windowMinutes": 300, "resetsAt": "2026-12-07T12:00:00+00:00"},
                "secondary": {"usedPercent": self.week, "windowMinutes": 10080, "resetsAt": self.week_reset},
            }}]}, {"id": "codex", "accounts": [{"rateLimits": {"primary": {"usedPercent": 99, "windowMinutes": 10080}}}]}]}
        return {self.kind: {"status": self.status}}

    def patch(self, path, body):
        self.patches.append(body["status"])
        allowed = {
            "scan": {"running": {"paused", "stopped"}, "rate_limited": {"stopped"}, "paused": {"pending", "stopped"},
                     "stopped": {"pending"}, "pending": {"stopped"}},
            "assessment": {"running": {"stopped"}, "pending": {"stopped"}, "stopped": {"pending"}},
        }[self.kind]
        assert body["status"] in allowed.get(self.status, set()), (self.status, body)
        self.status = body["status"]
        return {self.kind: {"status": self.status}}

    def psql(self, sql):
        if "status='failed' order by id" in sql:
            return self.failed if "step_metadata" in sql or "assessment_jobs" in sql else []
        if "jsonb_object_keys" in sql:
            return [f"{k}|{v}" for k, v in self.models.items()] if "post_process" not in sql else []
        if "not (raw_token_usage->'modelUsage' ?" in sql:
            return [str(self.missing if "post_process" not in sql else 0)]
        if "fallback_credit" in sql:
            return [str(self.fallback if "post_process" not in sql else 0)]
        if "jsonb_typeof(raw_token_usage->'modelUsage')='object';" in sql:
            return [str(sum(self.models.values()))]
        if "group by 1 order by 1" in sql:
            return ["completed|3"]
        raise AssertionError(sql)

    def sleep(self, seconds):
        self.clock += seconds
        self.loops += 1
        if self.status == "pending":  # the engine picks the resumed run up
            self.status = "running"
        action = self.script.get(self.loops)
        if action:
            action(self)
        if self.loops > 2000:
            raise AssertionError("guard did not finish")


@pytest.fixture
def run(tmp_path, monkeypatch):
    def _run(world, caps="FIVE_HOUR_CAP=85\nWEEKLY_CAP=80\nMAX_WEEKS=2\n"):
        guard = load()
        (tmp_path / "caps.env").write_text(caps)
        monkeypatch.setattr(guard, "get", world.get)
        monkeypatch.setattr(guard, "patch", world.patch)
        monkeypatch.setattr(guard, "psql", world.psql)
        monkeypatch.setattr(guard.time, "sleep", world.sleep)
        monkeypatch.setattr(guard.time, "time", lambda: world.clock)
        log = tmp_path / "guard.log"
        with pytest.raises(SystemExit) as exit_info:
            guard.main(["claude-guard.py", world.kind, "7", str(log), str(tmp_path / "caps.env")])
        pauses_file = Path(str(log) + ".pauses.jsonl")
        pauses = [json.loads(line) for line in pauses_file.read_text().splitlines()] if pauses_file.exists() else []
        return exit_info.value.code, log.read_text(), pauses

    return _run


def test_normal_run_ends_with_exit_0(run):
    world = World()
    world.script = {3: lambda w: setattr(w, "status", "completed")}
    code, log, pauses = run(world)
    assert code == 0 and world.patches == [] and pauses == []
    assert "quota=300m:10%,10080m:10%" in log  # only Claude windows are read


def test_five_hour_cap_pauses_then_resumes_after_reset(run):
    world = World()
    world.script = {
        2: lambda w: setattr(w, "five", 86.0),
        20: lambda w: setattr(w, "five", 60.0),  # still above cap - margin: stays paused
        40: lambda w: setattr(w, "five", 2.0),  # window reset
        60: lambda w: setattr(w, "status", "completed"),
    }
    code, log, pauses = run(world)
    assert code == 0
    assert world.patches == ["paused", "pending"]
    assert len(pauses) == 1 and pauses[0]["from_status"] == "running" and "resumed_at" in pauses[0]
    assert "300m 86% >= 85%" in pauses[0]["reasons"][0]


def test_rate_limited_scan_is_stopped_not_paused(run):
    world = World(status="rate_limited")
    world.five = 90.0
    world.script = {10: lambda w: setattr(w, "five", 1.0), 30: lambda w: setattr(w, "status", "completed")}
    code, _, pauses = run(world)
    assert code == 0 and world.patches == ["stopped", "pending"] and len(pauses) == 1


def test_weekly_cap_pause_waits_for_the_weekly_reset(run):
    world = World()
    world.week = 81.0
    world.script = {
        50: lambda w: (setattr(w, "five", 0.0)),  # a 5-hour reset alone does not resume
        100: lambda w: (setattr(w, "week", 1.0), setattr(w, "week_reset", "2026-12-21T07:00:00+00:00")),
        130: lambda w: setattr(w, "status", "completed"),
    }
    code, log, pauses = run(world)
    assert code == 0 and world.patches == ["paused", "pending"]
    assert pauses[0]["reasons"] == ["10080m 81% >= 80% (resets 2026-12-14T07:00:00+00:00)"]


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda w: w.models.update({"claude-sonnet-5-5": 1}), "unexpected model usage"),
        (lambda w: setattr(w, "missing", 1), "unexpected model usage"),
        (lambda w: setattr(w, "fallback", 1), "fallback_credit"),
        (lambda w: setattr(w, "failed", ["11:Claude refused the request (usage policy)"]), "provider/egress/auth failure"),
        (lambda w: setattr(w, "failed", ["12:proxy denied: not_allowlisted"]), "provider/egress/auth failure"),
    ],
)
def test_stops_on_model_billing_refusal_or_egress_failures(run, mutate, needle):
    world = World()
    world.script = {2: mutate}
    code, log, _ = run(world)
    assert code == 3 and world.patches == ["stopped"] and needle in log


def test_helper_model_and_plain_failures_do_not_stop(run):
    world = World()
    world.models["claude-haiku-5-5"] = 1
    world.failed = ["13:Claude Code exited with an internal error"]
    world.script = {3: lambda w: setattr(w, "status", "completed")}
    code, _, _ = run(world)
    assert code == 0 and world.patches == []


def test_external_stop_exits_4(run):
    world = World()
    world.script = {2: lambda w: setattr(w, "status", "stopped")}
    code, log, _ = run(world)
    assert code == 4 and world.patches == [] and "by someone else" in log


def test_third_weekly_window_stops_the_run(run):
    world = World()
    world.script = {
        5: lambda w: setattr(w, "week_reset", "2026-12-21T07:00:00+00:00"),
        30: lambda w: setattr(w, "week_reset", "2026-12-28T07:00:00+00:00"),
    }
    code, log, _ = run(world)
    assert code == 5 and world.patches == ["stopped"] and "more than 2 weekly windows" in log


def test_same_week_reported_across_the_hour_counts_once(run):
    world = World()
    world.week_reset = "2026-12-14T06:59:59.926139+00:00"
    world.script = {
        8: lambda w: setattr(w, "week_reset", "2026-12-14T07:00:00.259967+00:00"),
        16: lambda w: setattr(w, "week_reset", "2026-12-21T07:00:00+00:00"),
        24: lambda w: setattr(w, "status", "completed"),
    }
    code, _, _ = run(world)
    assert code == 0


def test_pause_file_pauses_and_resumes(run, tmp_path):
    world = World()
    flag = tmp_path / "PAUSE"
    world.script = {2: lambda w: flag.write_text(""), 20: lambda w: flag.unlink(), 40: lambda w: setattr(w, "status", "completed")}
    code, _, pauses = run(world)
    assert code == 0 and world.patches == ["paused", "pending"] and pauses[0]["reasons"] == ["PAUSE file present"]


def test_unreadable_usage_pauses_until_it_is_readable(run):
    world = World()
    world.script = {
        1: lambda w: setattr(w, "quota_error", True),
        200: lambda w: setattr(w, "quota_error", False),
        260: lambda w: setattr(w, "status", "completed"),
    }
    code, log, pauses = run(world)
    assert code == 0 and world.patches == ["paused", "pending"] and "usage reads failed" in pauses[0]["reasons"][0]


def test_assessment_pause_uses_stop_and_resume(run):
    world = World(kind="assessment")
    world.script = {
        2: lambda w: setattr(w, "five", 95.0),
        30: lambda w: setattr(w, "five", 0.0),
        50: lambda w: setattr(w, "status", "completed"),
    }
    code, _, pauses = run(world)
    assert code == 0 and world.patches == ["stopped", "pending"] and len(pauses) == 1
