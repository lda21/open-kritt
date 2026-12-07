import json

from loadtest.cmd import Result
from loadtest.containers import (
    ContainerMonitor,
    cgroup_dir,
    parse_memory_events,
    parse_runner_name,
    read_cgroup_memory,
)
from loadtest.procfs import HostSampler, disk_rates, parse_cpu_times, parse_diskstats, parse_meminfo, parse_psi

from .fakes import Clock, FakeRunner

STAT_1 = "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 2 3 4\n"
STAT_2 = "cpu  200 0 200 1400 0 0 0 0 0 0\n"
MEMINFO = "MemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 100 kB\nSwapFree: 60 kB\n"
PSI = "some avg10=12.50 avg60=1.00 avg300=0.50 total=1\nfull avg10=3.25 avg60=0.10 avg300=0.00 total=1\n"
DISK_1 = "   8       0 sda 100 0 1000 0 50 0 2000 0 0 100 0 0 0 0 0\n   7 0 loop0 9 0 9 0 9 0 9 0 0 9 0\n"
DISK_2 = "   8       0 sda 200 0 3000 0 150 0 4000 0 0 600 0 0 0 0 0\n   7 0 loop0 99 0 99 0 99 0 99 0 0 99 0\n"


def test_cpu_meminfo_psi_parsers():
    assert parse_cpu_times(STAT_1) == (200, 1000)
    mem = parse_meminfo(MEMINFO)
    assert mem["MemTotal"] == 1000 * 1024 and mem["SwapFree"] == 60 * 1024
    assert parse_psi(PSI) == {"some": 12.5, "full": 3.25}


def test_diskstats_rates_skip_loop_devices():
    first = parse_diskstats(DISK_1)
    second = parse_diskstats(DISK_2)
    assert set(first) == {"sda"}
    rates = disk_rates(first, second, 1.0)
    assert rates["iops"] == 200  # 100 reads + 100 writes
    assert rates["read_mb_s"] == 2000 * 512 / 1e6
    assert rates["write_mb_s"] == 2000 * 512 / 1e6
    assert rates["util_pct"] == 50.0
    assert disk_rates({}, second, 1.0)["iops"] is None


def test_host_sampler_reads_a_proc_tree(tmp_path):
    proc = tmp_path / "proc"
    (proc / "pressure").mkdir(parents=True)
    (proc / "stat").write_text(STAT_1)
    (proc / "meminfo").write_text(MEMINFO)
    (proc / "loadavg").write_text("4.00 3.00 2.00 1/100 1\n")
    (proc / "diskstats").write_text(DISK_1)
    for name in ("cpu", "memory", "io"):
        (proc / "pressure" / name).write_text(PSI)
    clock = Clock(0)

    class Vfs:
        f_bavail = 10
        f_frsize = 4096

    sampler = HostSampler(proc_root=str(proc), devices={"sda"}, clock=clock, statvfs=lambda p: Vfs())
    first = sampler.sample()
    assert first["cpu_pct"] is None and first["disk"]["iops"] is None
    (proc / "stat").write_text(STAT_2)
    (proc / "diskstats").write_text(DISK_2)
    clock.sleep(2)
    second = sampler.sample()
    assert second["cpu_pct"] == 200 / 800 * 100
    assert second["disk"]["iops"] == 100
    assert second["mem_used"] == 600 * 1024 and second["swap_used"] == 40 * 1024
    assert second["disk_free"] == 40960 and second["load1"] == 4.0
    assert second["psi"]["memory_some"] == 12.5 and second["psi"]["io_full"] == 3.25


def test_parse_runner_name_maps_workspace_ids_to_jobs():
    assert parse_runner_name("open-kritt-scan-metadata-42-0123456789ab") == {"kind": "step", "id": 42}
    assert parse_runner_name("open-kritt-scan-metadata-1000000007-0123456789ab") == {"kind": "post_process", "id": 7}
    assert parse_runner_name("open-kritt-scan-metadata-1500000009-0123456789ab") == {"kind": "assessment_job", "id": 9}
    assert parse_runner_name("open-kritt-scan-metadata-1900000003-abc") == {"kind": "evidence", "id": 3}
    assert parse_runner_name("open-kritt-scan-job-abc")["kind"] == "unknown"


def _cgroup(root, cid, *, current, peak=None, events="oom 0\noom_kill 0\n", limit="1610612736", anon=None):
    path = root / "system.slice" / f"docker-{cid}.scope"
    path.mkdir(parents=True, exist_ok=True)
    (path / "memory.current").write_text(f"{current}\n")
    if peak is not None:
        (path / "memory.peak").write_text(f"{peak}\n")
    (path / "memory.events").write_text(events)
    (path / "memory.max").write_text(limit + "\n")
    (path / "memory.stat").write_text(f"anon {anon or current // 2}\nfile 100\n")
    return path


def test_memory_peak_and_events_parsing(tmp_path):
    path = _cgroup(tmp_path, "abc", current=100, peak=900, events="low 0\nhigh 2\nmax 5\noom 1\noom_kill 1\n")
    assert parse_memory_events(path.joinpath("memory.events").read_text())["oom_kill"] == 1
    reading = read_cgroup_memory(cgroup_dir("abc", str(tmp_path)))
    assert reading == {
        "current": 100,
        "peak": 900,
        "limit": 1610612736,
        "anon": 50,
        "file": 100,
        "oom": 1,
        "oom_kill": 1,
    }
    cgroupfs = tmp_path / "docker" / "def"
    cgroupfs.mkdir(parents=True)
    (cgroupfs / "memory.current").write_text("5\n")
    (cgroupfs / "memory.max").write_text("max\n")
    reading = read_cgroup_memory(cgroup_dir("def", str(tmp_path)))
    assert reading["current"] == 5 and reading["peak"] is None and reading["limit"] is None
    assert cgroup_dir("missing", str(tmp_path)) is None


def test_container_monitor_keeps_peak_after_runner_exit(tmp_path):
    listing = {"out": "aaa\topen-kritt-scan-metadata-12-0123456789ab\n"}

    def handler(argv, input_text):
        if argv[:2] == ["docker", "ps"]:
            return Result(0, listing["out"], "")
        if argv[:2] == ["docker", "inspect"]:
            return Result(0, f"svc-{argv[-1]}\n", "")
        return Result(1, "", "")

    clock = Clock(100)
    monitor = ContainerMonitor(
        FakeRunner(handler), cgroup_root=str(tmp_path), clock=clock, service_containers=("open-kritt-engine",)
    )
    monitor.context = {"level": 4, "phase": "levels"}
    _cgroup(tmp_path, "aaa", current=300, peak=700)
    _cgroup(tmp_path, "svc-open-kritt-engine", current=50, peak=80)
    first = monitor.poll()
    assert first["runner_count"] == 1 and first["runner_current_bytes"] == [300]
    assert first["services"]["open-kritt-engine"]["peak"] == 80
    _cgroup(tmp_path, "aaa", current=200, peak=1200)
    clock.sleep(2)
    monitor.poll()
    listing["out"] = ""
    clock.sleep(2)
    assert monitor.poll()["runner_count"] == 0
    (record,) = monitor.all_records()
    data = record.as_dict()
    assert data["peak_bytes"] == 1200 and data["max_current_bytes"] == 300
    assert data["kind"] == "step" and data["job_id"] == 12 and data["level"] == 4
    assert data["exited_at"] == 104
    assert monitor.oom_kills() == 0


def test_container_monitor_counts_oom_events_and_cgroup_kills(tmp_path):
    monitor = ContainerMonitor(FakeRunner(), cgroup_root=str(tmp_path))
    event = {"Action": "oom", "Actor": {"Attributes": {"name": "open-kritt-scan-metadata-1500000002-ab"}}, "time": 1}
    assert monitor.handle_event_line(json.dumps(event))["job"] == {"kind": "assessment_job", "id": 2}
    monitor.handle_event_line(json.dumps({"Action": "die", "Actor": {"Attributes": {"name": "x", "exitCode": "137"}}}))
    monitor.handle_event_line(json.dumps({"Action": "die", "Actor": {"Attributes": {"name": "y", "exitCode": "0"}}}))
    monitor.handle_event_line("not json")
    assert monitor.oom_kills() == 1
    assert monitor.sigkill_exits() == 1
