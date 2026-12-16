import os

import pytest
from test_adaptive_concurrency import Clock, write_proc

from open_kritt_engine.host_metrics import (
    DiskActivitySampler,
    HostMetricsSampler,
    device_numbers,
    read_diskstats,
    read_pressure_averages,
)

IO_PRESSURE = "some avg10=4.00 avg60=23.50 avg300=28.10 total=99\nfull avg10=1.00 avg60=9.00 avg300=12.00 total=50\n"


def diskstats(reads, read_sectors, writes, write_sectors, *, major=259, minor=1, name="nvme0n1p1"):
    # major minor name reads merged sectors ms writes merged sectors ms in_flight io_ms weighted_ms ...
    return (
        "   7       0 loop0 10 0 20 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
        f" {major} {minor} {name} {reads} 5 {read_sectors} 100 {writes} 7 {write_sectors} 300 0 400 500 0 0 0 0 0 0\n"
    )


def data_dir_sampler(tmp_path, monkeypatch, text, *, numbers=(259, 1)):
    proc = tmp_path / "proc"
    proc.mkdir(exist_ok=True)
    (proc / "diskstats").write_text(text)
    monkeypatch.setattr("open_kritt_engine.host_metrics.device_numbers", lambda path: numbers)
    clock = Clock()
    return DiskActivitySampler(tmp_path / "data", proc_root=proc, clock=clock), proc, clock


def test_pressure_averages_read_all_three_windows_of_the_some_line(tmp_path):
    (tmp_path / "pressure").mkdir()
    (tmp_path / "pressure" / "io").write_text(IO_PRESSURE)
    assert read_pressure_averages(tmp_path, "io") == {"avg10": 4.0, "avg60": 23.5, "avg300": 28.1}
    assert read_pressure_averages(tmp_path, "memory") == {"avg10": None, "avg60": None, "avg300": None}
    (tmp_path / "pressure" / "io").write_text("some avg10=1.00 avg60=oops\n")
    assert read_pressure_averages(tmp_path, "io") == {"avg10": 1.0, "avg60": None, "avg300": None}


def test_host_sampler_reports_io_pressure_over_10_60_and_300_seconds(tmp_path):
    proc = tmp_path / "proc"
    write_proc(proc, stat="cpu  1 0 1 8 0 0 0 0\n", pressure={"io": IO_PRESSURE})
    metrics = HostMetricsSampler(proc_root=proc, cgroup_root=tmp_path / "cg", cpu_count=2).sample()
    assert (metrics.io_pressure, metrics.io_pressure_avg60, metrics.io_pressure_avg300) == (4.0, 23.5, 28.1)
    assert metrics.as_dict()["io_pressure_avg60"] == 23.5


def test_read_diskstats_parses_counters_and_skips_malformed_lines(tmp_path):
    assert read_diskstats(tmp_path) is None
    (tmp_path / "diskstats").write_text(diskstats(100, 800, 50, 4096) + "  8 0 sda short\n 8 1 sda1 x 0 0 0 0 0 0 0\n")
    stats = read_diskstats(tmp_path)
    assert set(stats) == {(7, 0), (259, 1)}
    counters = stats[(259, 1)]
    assert (counters.name, counters.reads, counters.read_sectors, counters.writes, counters.write_sectors) == (
        "nvme0n1p1",
        100,
        800,
        50,
        4096,
    )


def test_device_numbers_for_an_existing_and_a_missing_path(tmp_path):
    expected = os.stat(tmp_path).st_dev
    assert device_numbers(tmp_path) == (os.major(expected), os.minor(expected))
    assert device_numbers(tmp_path / "missing") is None


def test_disk_activity_rates_are_deltas_between_two_samples(tmp_path, monkeypatch):
    sampler, proc, clock = data_dir_sampler(tmp_path, monkeypatch, diskstats(1000, 8000, 500, 40960))
    first = sampler.sample()
    assert first["available"] is True and first["device"] == "nvme0n1p1"
    assert first["write_ops_per_second"] is None and "first reading" in first["reason"]

    clock.advance(60)
    # +600 reads of 6144 sectors (3 MiB), +3000 writes of 245760 sectors (120 MiB) in 60 s.
    (proc / "diskstats").write_text(diskstats(1600, 14144, 3500, 286720))
    second = sampler.sample()
    assert second == {
        "available": True,
        "device": "nvme0n1p1",
        "seconds": 60.0,
        "reason": None,
        "read_ops_per_second": 10.0,
        "write_ops_per_second": 50.0,
        "read_mb_per_second": 0.05,
        "write_mb_per_second": 2.0,
    }


def test_disk_activity_restarts_after_a_counter_reset_or_a_still_clock(tmp_path, monkeypatch):
    sampler, proc, clock = data_dir_sampler(tmp_path, monkeypatch, diskstats(1000, 8000, 500, 40960))
    sampler.sample()
    clock.advance(30)
    (proc / "diskstats").write_text(diskstats(10, 80, 5, 400))
    reset = sampler.sample()
    assert reset["available"] and reset["write_ops_per_second"] is None and "restarted" in reset["reason"]
    (proc / "diskstats").write_text(diskstats(20, 80, 5, 400))
    still = sampler.sample()  # the clock did not move
    assert still["read_ops_per_second"] is None
    clock.advance(10)
    (proc / "diskstats").write_text(diskstats(120, 80, 5, 400))
    assert sampler.sample()["read_ops_per_second"] == pytest.approx(10.0)


@pytest.mark.parametrize(
    ("setup", "reason"),
    [
        ("no_path", "no data directory configured"),
        ("missing_path", "the data directory could not be read"),
        ("no_diskstats", "disk statistics are not readable here"),
        ("unknown_device", "the data directory's disk was not found in the disk statistics"),
        ("raises", "disk statistics could not be read"),
    ],
)
def test_disk_activity_is_not_available_instead_of_failing(tmp_path, monkeypatch, setup, reason):
    proc = tmp_path / "proc"
    proc.mkdir()
    path = tmp_path
    if setup == "no_path":
        path = None
    elif setup == "missing_path":
        path = tmp_path / "missing"
    elif setup == "unknown_device":
        # An overlay or btrfs data directory has device numbers with no diskstats line.
        (proc / "diskstats").write_text(diskstats(1, 1, 1, 1))
        monkeypatch.setattr("open_kritt_engine.host_metrics.device_numbers", lambda _path: (0, 42))
    elif setup == "raises":

        def broken(_root):
            raise RuntimeError("boom")

        monkeypatch.setattr("open_kritt_engine.host_metrics.read_diskstats", broken)
    result = DiskActivitySampler(path, proc_root=proc).sample()
    assert result == {
        "available": False,
        "device": None,
        "seconds": None,
        "reason": reason,
        "read_ops_per_second": None,
        "write_ops_per_second": None,
        "read_mb_per_second": None,
        "write_mb_per_second": None,
    }
