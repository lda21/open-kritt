"""Cheap, dependency-free host resource readings for the concurrency controller.

Everything here reads Linux pseudo files (``/proc`` and cgroup v2) and never
raises: a reading that is not available is ``None``. Scan runners are sibling
Docker containers, so host-wide figures (``/proc/stat``, ``/proc/meminfo``,
``/proc/pressure``) are what matters; the engine container's own cgroup is only
a fallback when ``/proc/meminfo`` cannot be read.
"""

from __future__ import annotations

import os
import shutil
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

PSI_RESOURCES = ("cpu", "memory", "io")


@dataclass(frozen=True)
class HostMetrics:
    sampled_at: float
    cpu_count: int | None = None
    cpu_busy_fraction: float | None = None
    load1_per_cpu: float | None = None
    memory_total_bytes: int | None = None
    memory_available_bytes: int | None = None
    disk_free_bytes: int | None = None
    # PSI "some" avg10 percentages (share of time at least one task stalled).
    cpu_pressure: float | None = None
    memory_pressure: float | None = None
    io_pressure: float | None = None
    # The engine container's own cgroup (v2): stall pressure and memory use
    # against its limit. These show when the engine process, not the host, is
    # the bottleneck (for example a small CPU or memory cap on the container).
    engine_cpu_pressure: float | None = None
    engine_memory_pressure: float | None = None
    engine_memory_used_fraction: float | None = None

    @property
    def memory_available_fraction(self) -> float | None:
        if not self.memory_total_bytes or self.memory_available_bytes is None:
            return None
        return max(0.0, min(1.0, self.memory_available_bytes / self.memory_total_bytes))

    @property
    def cpu_utilization(self) -> float | None:
        """Busy fraction from ``/proc/stat``; falls back to load average per CPU."""

        if self.cpu_busy_fraction is not None:
            return self.cpu_busy_fraction
        return self.load1_per_cpu

    @property
    def usable(self) -> bool:
        """At least one signal the controller can decide on."""

        return any(
            value is not None
            for value in (
                self.cpu_utilization,
                self.memory_available_fraction,
                self.memory_pressure,
                self.io_pressure,
            )
        )

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["memory_available_fraction"] = self.memory_available_fraction
        data["cpu_utilization"] = self.cpu_utilization
        return data


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def read_cpu_times(proc_root: Path) -> tuple[int, int] | None:
    """Return ``(busy, total)`` jiffies from the aggregate ``cpu`` line of ``/proc/stat``."""

    text = _read_text(proc_root / "stat")
    if not text:
        return None
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0] != "cpu":
            continue
        try:
            values = [int(value) for value in fields[1:]]
        except ValueError:
            return None
        if len(values) < 4:
            return None
        # user nice system idle iowait irq softirq steal (guest time is already in user).
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        total = sum(values[:8])
        return max(0, total - idle), total
    return None


def read_meminfo(proc_root: Path) -> tuple[int | None, int | None]:
    text = _read_text(proc_root / "meminfo")
    if not text:
        return None, None
    found: dict[str, int] = {}
    for line in text.splitlines():
        name, separator, raw = line.partition(":")
        if not separator or name not in {"MemTotal", "MemAvailable"}:
            continue
        fields = raw.split()
        try:
            value = int(fields[0])
        except (IndexError, ValueError):
            continue
        found[name] = value * 1024 if len(fields) > 1 and fields[1].lower() == "kb" else value
    return found.get("MemTotal"), found.get("MemAvailable")


def read_cgroup_memory(cgroup_root: Path) -> tuple[int | None, int | None]:
    """cgroup v2 ``(limit, available)``; ``(None, None)`` without a numeric limit."""

    limit_text = (_read_text(cgroup_root / "memory.max") or "").strip()
    current_text = (_read_text(cgroup_root / "memory.current") or "").strip()
    try:
        limit = int(limit_text)
        current = int(current_text)
    except ValueError:
        return None, None
    return limit, max(0, limit - current)


def read_loadavg(proc_root: Path) -> float | None:
    text = _read_text(proc_root / "loadavg")
    if not text:
        return None
    try:
        return float(text.split()[0])
    except (IndexError, ValueError):
        return None


def read_pressure(proc_root: Path, resource: str) -> float | None:
    """Return the PSI ``some avg10`` percentage, or ``None`` when PSI is unavailable."""

    return _parse_pressure(_read_text(proc_root / "pressure" / resource))


def read_cgroup_pressure(cgroup_root: Path, resource: str) -> float | None:
    """The same figure for one cgroup v2 (``cpu.pressure``, ``memory.pressure``)."""

    return _parse_pressure(_read_text(cgroup_root / f"{resource}.pressure"))


def _parse_pressure(text: str | None) -> float | None:
    if not text:
        return None
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0] != "some":
            continue
        for field in fields[1:]:
            key, _, value = field.partition("=")
            if key == "avg10":
                try:
                    return max(0.0, float(value))
                except ValueError:
                    return None
    return None


class HostMetricsSampler:
    """Thread-safe sampler; CPU busy time is measured between consecutive samples."""

    def __init__(
        self,
        *,
        proc_root: str | Path = "/proc",
        cgroup_root: str | Path = "/sys/fs/cgroup",
        disk_path: str | Path | None = None,
        min_interval_seconds: float = 2.0,
        clock=time.monotonic,
        cpu_count: int | None = None,
    ):
        self.proc_root = Path(proc_root)
        self.cgroup_root = Path(cgroup_root)
        self.disk_path = str(disk_path) if disk_path else None
        self.min_interval_seconds = max(0.0, float(min_interval_seconds))
        self.clock = clock
        self._cpu_count = cpu_count
        self._lock = threading.Lock()
        self._last_cpu: tuple[int, int] | None = None
        self._last: HostMetrics | None = None

    def _cpus(self) -> int | None:
        if self._cpu_count is not None:
            return self._cpu_count
        try:
            return len(os.sched_getaffinity(0)) or os.cpu_count()
        except (AttributeError, OSError):
            return os.cpu_count()

    def sample(self) -> HostMetrics:
        with self._lock:
            now = self.clock()
            if self._last is not None and now - self._last.sampled_at < self.min_interval_seconds:
                return self._last
            try:
                metrics = self._sample(now)
            except Exception:  # noqa: BLE001 - metrics must never break dispatch
                metrics = HostMetrics(sampled_at=now)
            self._last = metrics
            return metrics

    def _sample(self, now: float) -> HostMetrics:
        cpus = self._cpus()
        busy_fraction = None
        cpu_times = read_cpu_times(self.proc_root)
        if cpu_times is not None and self._last_cpu is not None:
            busy_delta = cpu_times[0] - self._last_cpu[0]
            total_delta = cpu_times[1] - self._last_cpu[1]
            if total_delta > 0 and busy_delta >= 0:
                busy_fraction = max(0.0, min(1.0, busy_delta / total_delta))
        self._last_cpu = cpu_times

        load1 = read_loadavg(self.proc_root)
        load_per_cpu = load1 / cpus if load1 is not None and cpus else None

        total, available = read_meminfo(self.proc_root)
        if total is None or available is None:
            total, available = read_cgroup_memory(self.cgroup_root)

        disk_free = None
        if self.disk_path:
            try:
                disk_free = int(shutil.disk_usage(self.disk_path).free)
            except OSError:
                disk_free = None

        limit, cgroup_available = read_cgroup_memory(self.cgroup_root)
        engine_memory = (
            max(0.0, min(1.0, 1 - cgroup_available / limit)) if limit and cgroup_available is not None else None
        )

        return HostMetrics(
            sampled_at=now,
            cpu_count=cpus,
            cpu_busy_fraction=busy_fraction,
            load1_per_cpu=load_per_cpu,
            memory_total_bytes=total,
            memory_available_bytes=available,
            disk_free_bytes=disk_free,
            cpu_pressure=read_pressure(self.proc_root, "cpu"),
            memory_pressure=read_pressure(self.proc_root, "memory"),
            io_pressure=read_pressure(self.proc_root, "io"),
            engine_cpu_pressure=read_cgroup_pressure(self.cgroup_root, "cpu"),
            engine_memory_pressure=read_cgroup_pressure(self.cgroup_root, "memory"),
            engine_memory_used_fraction=engine_memory,
        )
