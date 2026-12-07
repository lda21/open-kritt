"""Host readings from /proc (CPU, load, memory, swap, PSI, disk I/O) and statvfs.

Every reader takes the text it parses, so tests feed fixed strings; the
:class:`HostSampler` reads the files and turns counters into rates.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, Optional

SECTOR_BYTES = 512
SKIP_DEVICE_PREFIXES = ("loop", "ram", "zram", "dm-", "sr", "fd", "nbd")


def parse_cpu_times(text: Optional[str]) -> Optional[tuple]:
    """(busy, total) jiffies from the aggregate ``cpu`` line of /proc/stat."""

    if not text:
        return None
    for line in text.splitlines():
        if line.startswith("cpu "):
            fields = [int(x) for x in line.split()[1:] if x.isdigit()]
            if len(fields) < 4:
                return None
            idle = fields[3] + (fields[4] if len(fields) > 4 else 0)  # idle + iowait
            total = sum(fields[:8])  # guest time is already in user/nice
            return total - idle, total
    return None


def parse_meminfo(text: Optional[str]) -> dict:
    out: dict = {}
    if not text:
        return out
    for line in text.splitlines():
        name, sep, raw = line.partition(":")
        if not sep:
            continue
        parts = raw.split()
        if not parts:
            continue
        try:
            value = int(parts[0])
        except ValueError:
            continue
        if len(parts) > 1 and parts[1].lower() == "kb":
            value *= 1024
        out[name.strip()] = value
    return out


def parse_loadavg(text: Optional[str]) -> Optional[float]:
    if not text:
        return None
    try:
        return float(text.split()[0])
    except (IndexError, ValueError):
        return None


def parse_psi(text: Optional[str]) -> dict:
    """{'some': avg10, 'full': avg10} from a /proc/pressure file."""

    out: dict = {}
    if not text:
        return out
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        for item in parts[1:]:
            key, _, value = item.partition("=")
            if key == "avg10":
                try:
                    out[parts[0]] = float(value)
                except ValueError:
                    pass
    return out


def parse_diskstats(text: Optional[str], devices: Optional[set] = None) -> dict:
    """{device: (reads, sectors_read, writes, sectors_written, io_ticks_ms)}."""

    out: dict = {}
    if not text:
        return out
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 14:
            continue
        name = parts[2]
        if devices is not None:
            if name not in devices:
                continue
        elif name.startswith(SKIP_DEVICE_PREFIXES):
            continue
        try:
            reads = int(parts[3])
            sectors_read = int(parts[5])
            writes = int(parts[7])
            sectors_written = int(parts[9])
            io_ticks = int(parts[12])
        except ValueError:
            continue
        out[name] = (reads, sectors_read, writes, sectors_written, io_ticks)
    return out


def disk_rates(previous: dict, current: dict, seconds: float) -> dict:
    """IOPS, MB/s and the busiest device's utilisation between two snapshots."""

    if seconds <= 0 or not previous or not current:
        return {"iops": None, "read_mb_s": None, "write_mb_s": None, "util_pct": None}
    iops = read_bytes = write_bytes = 0.0
    util = 0.0
    for name, now in current.items():
        before = previous.get(name)
        if before is None:
            continue
        deltas = [max(0, a - b) for a, b in zip(now, before)]
        iops += deltas[0] + deltas[2]
        read_bytes += deltas[1] * SECTOR_BYTES
        write_bytes += deltas[3] * SECTOR_BYTES
        util = max(util, min(100.0, deltas[4] / (seconds * 1000.0) * 100.0))
    return {
        "iops": iops / seconds,
        "read_mb_s": read_bytes / seconds / 1e6,
        "write_mb_s": write_bytes / seconds / 1e6,
        "util_pct": util,
    }


def whole_disks(sys_block: Path) -> Optional[set]:
    """Whole block devices listed in /sys/block, without loop/ram/dm devices."""

    try:
        names = {entry.name for entry in sys_block.iterdir()}
    except OSError:
        return None
    return {name for name in names if not name.startswith(SKIP_DEVICE_PREFIXES)}


class HostSampler:
    def __init__(
        self,
        *,
        proc_root: str = "/proc",
        sys_root: str = "/sys",
        disk_path: str = "/",
        devices: Optional[set] = None,
        clock: Callable[[], float] = None,
        statvfs: Callable = os.statvfs,
    ):
        import time

        self.proc = Path(proc_root)
        self.disk_path = disk_path
        self.devices = devices if devices is not None else whole_disks(Path(sys_root) / "block")
        self.clock = clock or time.monotonic
        self.statvfs = statvfs
        self._cpu = None
        self._disk = None
        self._disk_at = None

    def _read(self, *parts: str) -> Optional[str]:
        try:
            return self.proc.joinpath(*parts).read_text(encoding="utf-8")
        except OSError:
            return None

    def sample(self) -> dict:
        now = self.clock()
        cpu_pct = None
        cpu = parse_cpu_times(self._read("stat"))
        if cpu and self._cpu:
            busy = cpu[0] - self._cpu[0]
            total = cpu[1] - self._cpu[1]
            if total > 0:
                cpu_pct = max(0.0, min(100.0, busy / total * 100.0))
        if cpu:
            self._cpu = cpu
        mem = parse_meminfo(self._read("meminfo"))
        disk = parse_diskstats(self._read("diskstats"), self.devices)
        rates = disk_rates(self._disk or {}, disk, (now - self._disk_at) if self._disk_at is not None else 0.0)
        self._disk, self._disk_at = disk, now
        free = None
        try:
            st = self.statvfs(self.disk_path)
            free = st.f_bavail * st.f_frsize
        except OSError:
            pass
        swap_total = mem.get("SwapTotal")
        swap_free = mem.get("SwapFree")
        cpus = os.cpu_count() or 1
        load1 = parse_loadavg(self._read("loadavg"))
        return {
            "cpu_pct": cpu_pct,
            "load1": load1,
            "load1_per_cpu": (load1 / cpus) if load1 is not None else None,
            "mem_total": mem.get("MemTotal"),
            "mem_available": mem.get("MemAvailable"),
            "mem_used": (mem["MemTotal"] - mem["MemAvailable"])
            if "MemTotal" in mem and "MemAvailable" in mem
            else None,
            "swap_used": (swap_total - swap_free) if swap_total is not None and swap_free is not None else None,
            "disk_free": free,
            "disk": rates,
            "psi": {
                "cpu_some": parse_psi(self._read("pressure", "cpu")).get("some"),
                "memory_some": parse_psi(self._read("pressure", "memory")).get("some"),
                "memory_full": parse_psi(self._read("pressure", "memory")).get("full"),
                "io_some": parse_psi(self._read("pressure", "io")).get("some"),
                "io_full": parse_psi(self._read("pressure", "io")).get("full"),
            },
        }
