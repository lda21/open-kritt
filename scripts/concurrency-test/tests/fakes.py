"""Fakes shared by the tests: clock, command runner, psql, API, containers and an engine world."""

from __future__ import annotations

import json
from pathlib import Path

from loadtest.cmd import Result
from loadtest.settings import parse_env


class Clock:
    def __init__(self, now: float = 1_800_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class FakeRunner:
    """Records argv lists; answers through a handler."""

    def __init__(self, handler=None):
        self.calls = []
        self.handler = handler or (lambda argv, input_text: Result(0, "", ""))

    def run(self, argv, *, input_text=None, timeout=60.0):
        self.calls.append((list(argv), input_text))
        return self.handler(list(argv), input_text)

    def popen_lines(self, argv):  # pragma: no cover - not used in tests
        raise OSError("no docker in tests")


class FakeApi:
    def __init__(self, scans=None, assessments=None, status=None):
        self.scans = dict(scans or {})
        self.assessments = dict(assessments or {})
        self.status = status
        self.calls = []

    def concurrency_status(self):
        if isinstance(self.status, Exception):
            raise self.status
        return self.status or {"available": False}

    def scan(self, scan_id):
        return {"id": scan_id, "status": self.scans.get(scan_id, "running")}

    def set_scan_status(self, scan_id, status):
        self.calls.append(("scan", scan_id, status))
        self.scans[scan_id] = status
        return {"status": status}

    def assessment(self, assessment_id):
        return {"id": assessment_id, "status": self.assessments.get(assessment_id, "running")}

    def set_assessment_status(self, assessment_id, status):
        self.calls.append(("assessment", assessment_id, status))
        self.assessments[assessment_id] = status
        return {"status": status}


class FakeContainers:
    def __init__(self):
        self.context = {}
        self.records = []
        self.services = {}
        self.events = []
        self.ooms = 0

    def poll(self):
        return {"runners_listed": True, "runner_count": 0, "runner_current_bytes": [], "services": {}}

    def all_records(self):
        return list(self.records)

    def oom_kills(self):
        return self.ooms

    def sigkill_exits(self):
        return 0


class FakeRecord:
    def __init__(self, **values):
        self.values = values

    def as_dict(self):
        return dict(self.values)


class FakePsql:
    """Answers queries by a marker substring; unknown queries return []."""

    def __init__(self, answers=None):
        self.answers = answers or {}
        self.queries = []

    def query(self, sql):
        from loadtest.psql import assert_select_only

        assert_select_only(sql)
        self.queries.append(sql)
        for marker, answer in self.answers.items():
            if marker in sql:
                return answer(sql) if callable(answer) else answer
        return []


class World:
    """A tiny simulated engine driven by the runtime file the tool writes.

    Each tick runs ``min(ENGINE_WORKER_COUNT, backlog)`` units and completes
    ``completions_per_unit`` of them per tick.
    """

    def __init__(self, runtime_path: Path, clock: Clock, *, backlog: int = 10_000, items=("scan:1",)):
        self.runtime_path = runtime_path
        self.clock = clock
        self.backlog = backlog
        self.items = list(items)
        self.finished = []
        self.audit = []
        self.errors = {}
        self.db_now = "2026-12-07 10:00:00+00"
        self.audit_start_id = 0
        self.ticks = 0
        self.worker_counts = []
        self.modes = []
        self.inject = {}  # tick number -> callable(sample) or exception
        self.throttles_per_tick = 0
        self.started = False
        self.stopped = False

    def start(self, runner_poll_interval=2.0):
        self.started = True
        return {"db_now": self.db_now}

    def stop(self):
        self.stopped = True

    def tick(self, context):
        self.ticks += 1
        values = parse_env(self.runtime_path.read_text())
        level = int(values.get("ENGINE_WORKER_COUNT", "2"))
        self.worker_counts.append(level)
        self.modes.append(values.get("ENGINE_CONCURRENCY_MODE"))
        running = min(level, self.backlog)
        done = (running + 1) // 2
        self.backlog = max(0, self.backlog - done)
        now = self.clock()
        new_finished = [
            {
                "job_table": "step",
                "id": self.ticks * 1000 + i,
                "status": "completed",
                "run_time_ms": 60000.0,
                "observed_at": now,
                "finished_at": None,
            }
            for i in range(done)
        ]
        self.finished.extend(new_finished)
        throttles = [{"kind": "rate_limited", "id": i} for i in range(self.throttles_per_tick)]
        per_item = running // len(self.items) if self.items else 0
        items = {
            key: {
                "status": "running" if self.backlog else "completed",
                "running": per_item,
                "has_queued_work": bool(self.backlog),
                "deferrals": 0,
            }
            for key in self.items
        }
        sample = {
            "t": now,
            **context,
            "db_now": self.db_now,
            "host": {
                "mem_total": 64 * 2**30,
                "mem_available": 40 * 2**30,
                "disk_free": 500 * 2**30,
                "cpu_pct": 10.0 * running,
            },
            "runners": {"count": running, "oom_kills_total": 0},
            "db": {"connections": 10, "max_connections": 200, "connections_pct": 5.0},
            "items": items,
            "running_units": running,
            "new_finished": new_finished,
            "new_throttles": throttles,
            "new_refusals": [],
            "new_job_finished": [{"status": "completed"} for _ in new_finished],
            "engine": {
                "runners": {"target": level, "state": values.get("ENGINE_CONCURRENCY_MODE"), "backoff_active": False},
                "gates": [{"account": "codex-1", "active": min(running, 15), "peak": min(running, 15), "limit": 15}],
            },
        }
        hook = self.inject.get(self.ticks)
        if isinstance(hook, BaseException):
            raise hook
        if callable(hook):
            hook(sample)
        return sample


def write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data))
