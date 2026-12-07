"""Runner, engine and database container memory from cgroup v2, plus OOM events.

Scan runners are started by the engine with ``docker run --rm --name
open-kritt-scan-metadata-<N>-<hash> --label open-kritt.scan-runner=1``
(engine/open_kritt_engine/harnesses.py ``_scan_docker_command`` and
``_docker_container_name``). ``N`` is the job workspace id:

* ``N < 1_000_000_000``: ``workflows.step_metadata.id`` (a workflow step job);
* ``1_000_000_000 <= N < 1_500_000_000``: post-processing, ``post_process_metadata.id = N - 1e9``
  (``post_processing.POST_WORKSPACE_ID_OFFSET``);
* ``1_500_000_000 <= N < 1_900_000_000``: ``workflows.assessment_jobs.id = N - 1.5e9``
  (``assessments.processor.ASSESSMENT_WORKSPACE_ID_OFFSET``);
* ``N >= 1_900_000_000``: an assessment evidence workspace (no model runner).

Because runners are removed on exit (``--rm``), their cgroup disappears with
them: ``memory.peak`` is read on every poll while the runner is alive and the
last reading is kept as its peak (a lower bound for the final seconds). OOM
kills are also taken from ``docker events`` (``oom`` and ``die`` with exit code
137), which survive the container's removal.
"""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Callable, Optional

from .cmd import CommandRunner

RUNNER_LABEL = "open-kritt.scan-runner=1"
RUNNER_NAME_RE = re.compile(r"^open-kritt-scan-metadata-(\d+)-[0-9a-f]+$")
POST_OFFSET = 1_000_000_000
ASSESSMENT_OFFSET = 1_500_000_000
EVIDENCE_OFFSET = 1_900_000_000


def parse_runner_name(name: str) -> dict:
    match = RUNNER_NAME_RE.match(name or "")
    if not match:
        return {"kind": "unknown", "id": None}
    number = int(match.group(1))
    if number >= EVIDENCE_OFFSET:
        return {"kind": "evidence", "id": number - EVIDENCE_OFFSET}
    if number >= ASSESSMENT_OFFSET:
        return {"kind": "assessment_job", "id": number - ASSESSMENT_OFFSET}
    if number >= POST_OFFSET:
        return {"kind": "post_process", "id": number - POST_OFFSET}
    return {"kind": "step", "id": number}


def parse_memory_events(text: Optional[str]) -> dict:
    out: dict = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            out[parts[0]] = int(parts[1])
    return out


def parse_memory_stat(text: Optional[str]) -> dict:
    return parse_memory_events(text)


def _read(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _read_int(path: Path) -> Optional[int]:
    text = _read(path)
    if text is None:
        return None
    text = text.strip()
    if text == "max":
        return None
    try:
        return int(text)
    except ValueError:
        return None


def cgroup_dir(container_id: str, cgroup_root: str = "/sys/fs/cgroup") -> Optional[Path]:
    """Locate a container's cgroup v2 directory (systemd or cgroupfs driver)."""

    root = Path(cgroup_root)
    candidates = [
        root / "system.slice" / f"docker-{container_id}.scope",
        root / "docker" / container_id,
        root / "docker.slice" / f"docker-{container_id}.scope",
    ]
    for candidate in candidates:
        if (candidate / "memory.current").exists():
            return candidate
    try:
        for parent in root.iterdir():
            if not parent.is_dir():
                continue
            for name in (f"docker-{container_id}.scope", container_id):
                candidate = parent / name
                if (candidate / "memory.current").exists():
                    return candidate
    except OSError:
        return None
    return None


def read_cgroup_memory(directory: Optional[Path]) -> Optional[dict]:
    if directory is None:
        return None
    current = _read_int(directory / "memory.current")
    if current is None:
        return None
    stat = parse_memory_stat(_read(directory / "memory.stat"))
    events = parse_memory_events(_read(directory / "memory.events"))
    return {
        "current": current,
        "peak": _read_int(directory / "memory.peak"),  # kernel >= 5.19
        "limit": _read_int(directory / "memory.max"),
        "anon": stat.get("anon"),
        "file": stat.get("file"),
        "oom": events.get("oom", 0),
        "oom_kill": events.get("oom_kill", 0),
    }


class RunnerRecord:
    def __init__(self, container_id: str, name: str, first_seen: float):
        self.container_id = container_id
        self.name = name
        parsed = parse_runner_name(name)
        self.kind = parsed["kind"]
        self.job_id = parsed["id"]
        self.first_seen = first_seen
        self.last_seen = first_seen
        self.exited_at: Optional[float] = None
        self.peak: Optional[int] = None
        self.max_current: Optional[int] = None
        self.max_anon: Optional[int] = None
        self.limit: Optional[int] = None
        self.oom_kill = 0
        self.readings = 0
        self.level = None
        self.phase = None

    def update(self, reading: dict, now: float) -> None:
        self.last_seen = now
        self.readings += 1
        for attr, key in (("max_current", "current"), ("max_anon", "anon")):
            value = reading.get(key)
            if value is not None:
                setattr(self, attr, max(getattr(self, attr) or 0, value))
        candidate = reading.get("peak")
        if candidate is None:
            candidate = reading.get("current")
        if candidate is not None:
            self.peak = max(self.peak or 0, candidate)
        self.limit = reading.get("limit") or self.limit
        self.oom_kill = max(self.oom_kill, int(reading.get("oom_kill") or 0))

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "job_id": self.job_id,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "exited_at": self.exited_at,
            "peak_bytes": self.peak,
            "max_current_bytes": self.max_current,
            "max_anon_bytes": self.max_anon,
            "limit_bytes": self.limit,
            "oom_kill": self.oom_kill,
            "readings": self.readings,
            "level": self.level,
            "phase": self.phase,
        }


class ContainerMonitor:
    """Tracks runner containers by label and named service containers by name."""

    def __init__(
        self,
        runner: Optional[CommandRunner] = None,
        *,
        cgroup_root: str = "/sys/fs/cgroup",
        service_containers: tuple = ("open-kritt-engine", "open-kritt-db"),
        clock: Callable[[], float] = None,
    ):
        import time

        self.runner = runner or CommandRunner()
        self.cgroup_root = cgroup_root
        self.service_containers = service_containers
        self.clock = clock or time.time
        self.runners: dict = {}
        self.finished: list = []
        self.services: dict = {}
        self.events: list = []
        self._lock = threading.Lock()
        self._service_ids: dict = {}
        self._events_proc = None
        self.context = {"level": None, "phase": None}

    # -- discovery ---------------------------------------------------------------------

    def list_runners(self) -> Optional[list]:
        result = self.runner.run(
            ["docker", "ps", "--no-trunc", "--filter", f"label={RUNNER_LABEL}", "--format", "{{.ID}}\t{{.Names}}"],
            timeout=20,
        )
        if result.returncode != 0:
            return None
        out = []
        for line in result.stdout.splitlines():
            parts = line.strip().split("\t")
            if len(parts) == 2:
                out.append((parts[0], parts[1]))
        return out

    def service_id(self, name: str) -> Optional[str]:
        if name not in self._service_ids:
            result = self.runner.run(["docker", "inspect", "--format", "{{.Id}}", name], timeout=20)
            self._service_ids[name] = (
                result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else None
            )
        return self._service_ids[name]

    # -- polling -------------------------------------------------------------------------

    def poll(self) -> dict:
        """One reading of every runner and service container; returns a sample summary."""

        now = self.clock()
        listed = self.list_runners()
        current_readings = []
        with self._lock:
            if listed is not None:
                seen = set()
                for container_id, name in listed:
                    seen.add(container_id)
                    record = self.runners.get(container_id)
                    if record is None:
                        record = RunnerRecord(container_id, name, now)
                        record.level = self.context.get("level")
                        record.phase = self.context.get("phase")
                        self.runners[container_id] = record
                    reading = read_cgroup_memory(cgroup_dir(container_id, self.cgroup_root))
                    if reading:
                        record.update(reading, now)
                        current_readings.append(reading["current"])
                for container_id in list(self.runners):
                    if container_id not in seen:
                        record = self.runners.pop(container_id)
                        record.exited_at = now
                        self.finished.append(record)
            services = {}
            for name in self.service_containers:
                reading = read_cgroup_memory(cgroup_dir(self.service_id(name) or "-", self.cgroup_root))
                if reading:
                    entry = self.services.setdefault(name, {"peak": 0, "oom_kill": 0})
                    entry["peak"] = max(entry["peak"], reading.get("peak") or reading["current"])
                    entry["oom_kill"] = max(entry["oom_kill"], reading.get("oom_kill") or 0)
                    services[name] = {
                        "current": reading["current"],
                        "peak": entry["peak"],
                        "limit": reading.get("limit"),
                    }
                else:
                    services[name] = None
            running = len(self.runners)
        return {
            "runners_listed": listed is not None,
            "runner_count": running,
            "runner_current_bytes": current_readings,
            "services": services,
        }

    def all_records(self) -> list:
        with self._lock:
            return [*self.finished, *self.runners.values()]

    # -- docker events -------------------------------------------------------------------

    def handle_event_line(self, line: str) -> Optional[dict]:
        try:
            event = json.loads(line)
        except (ValueError, TypeError):
            return None
        action = str(event.get("Action") or event.get("status") or "")
        actor = event.get("Actor") or {}
        attributes = actor.get("Attributes") or {}
        name = attributes.get("name") or ""
        exit_code = attributes.get("exitCode")
        record = None
        if action == "oom" or (action == "die" and str(exit_code) == "137"):
            record = {
                "time": event.get("time"),
                "action": action,
                "name": name,
                "exit_code": exit_code,
                "job": parse_runner_name(name),
            }
            with self._lock:
                self.events.append(record)
        return record

    def start_event_watch(self) -> None:
        try:
            self._events_proc = self.runner.popen_lines(
                [
                    "docker",
                    "events",
                    "--filter",
                    f"label={RUNNER_LABEL}",
                    "--filter",
                    "event=oom",
                    "--filter",
                    "event=die",
                    "--format",
                    "{{json .}}",
                ]
            )
        except OSError:
            self._events_proc = None
            return

        def pump():
            proc = self._events_proc
            for line in proc.stdout:  # type: ignore[union-attr]
                self.handle_event_line(line)

        threading.Thread(target=pump, name="docker-events", daemon=True).start()

    def stop_event_watch(self) -> None:
        if self._events_proc is not None:
            try:
                self._events_proc.terminate()
            except OSError:
                pass

    def oom_kills(self) -> int:
        """Distinct OOM-killed runners from docker events and cgroup counters."""

        with self._lock:
            names = {e["name"] for e in self.events if e["action"] == "oom"}
            records = [*self.finished, *self.runners.values()]
        names |= {r.name for r in records if r.oom_kill}
        return len(names)

    def sigkill_exits(self) -> int:
        """Runners that exited with 137 (OOM kill, or a timeout/stop kill)."""

        with self._lock:
            return len({e["name"] for e in self.events if e["action"] == "die"})
