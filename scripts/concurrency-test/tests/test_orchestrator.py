import json

import pytest

from loadtest.analysis import AbortLimits
from loadtest.orchestrator import Config, Orchestrator, level_settings, plan_levels
from loadtest.report import write_report
from loadtest.settings import LocalRuntimeFile, SettingsGuard, parse_env

from .fakes import Clock, FakeApi, FakeContainers, FakePsql, FakeRecord, World

ORIGINAL = "# live config\nENGINE_WORKER_COUNT=3\nENGINE_WORKERS_PER_ACCOUNT=15\nENGINE_SCAN_RUNNER_MEMORY_MB=1536\n"


def build(tmp_path, *, levels=(2, 4, 8, 12, 15), world_kwargs=None, cfg_kwargs=None, original=ORIGINAL, psql=None):
    runtime = tmp_path / "engine-runtime.env"
    runtime.write_text(original)
    clock = Clock()
    world = World(runtime, clock, **(world_kwargs or {}))
    out = tmp_path / "out"
    cfg = Config(
        out_dir=str(out),
        scan_ids=[1],
        levels=list(levels),
        window_seconds=120,
        sample_interval=5,
        min_completed=10,
        reach_timeout_seconds=60,
        abort=AbortLimits(throttle_events=3, window_seconds=300, min_disk_free_bytes=1, min_mem_available_bytes=1),
        **(cfg_kwargs or {}),
    )
    logs = []
    guard = SettingsGuard(LocalRuntimeFile(str(runtime)), str(out / "settings-journal.json"), log=logs.append)
    out.mkdir(parents=True, exist_ok=True)
    api = FakeApi(scans={1: "running"})
    containers = FakeContainers()
    orch = Orchestrator(
        cfg,
        guard=guard,
        collector=world,
        api=api,
        psql=psql or FakePsql(),
        containers=containers,
        clock=clock,
        sleep=clock.sleep,
        log=logs.append,
        report_writer=write_report,
    )
    return orch, world, runtime, api, containers, out


def test_plan_levels_respects_the_per_account_gate_and_max_level():
    cfg = Config(out_dir="x", levels=[2, 4, 8, 12, 15, 20])
    assert plan_levels(cfg, 15) == ([2, 4, 8, 12, 15], [20], 15)
    cfg.max_level = 8
    assert plan_levels(cfg, 15)[0] == [2, 4, 8]
    cfg.max_level, cfg.accounts = None, 2
    assert plan_levels(cfg, 15)[0] == [2, 4, 8, 12, 15, 20]


def test_level_settings_set_fixed_mode_and_host_cap():
    cfg = Config(out_dir="x", scan_ids=[1, 2, 3], assessment_ids=[9])
    settings = level_settings(cfg, 8, {"ENGINE_MAX_CONCURRENT_SCANS": "1"})
    assert settings == {
        "ENGINE_CONCURRENCY_MODE": "fixed",
        "ENGINE_WORKER_COUNT": 8,
        "ENGINE_MAX_WORKERS_PER_SCAN": 0,
        "ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS": 10,
        "ENGINE_MAX_CONCURRENT_SCANS": 3,
        "ENGINE_ASSESSMENT_WORKERS": 8,
    }
    assert "ENGINE_WORKERS_PER_ACCOUNT" not in settings


def test_steps_through_levels_and_restores_settings(tmp_path):
    orch, world, runtime, api, _, out = build(tmp_path)
    assert orch.run() == 0
    stepped = [lv for i, lv in enumerate(world.worker_counts) if i == 0 or world.worker_counts[i - 1] != lv]
    assert stepped == [2, 4, 8, 12, 15]
    assert max(world.worker_counts) <= 15
    assert set(world.modes) == {"fixed"}
    assert runtime.read_text() == ORIGINAL
    assert [lv["level"] for lv in orch.levels] == [2, 4, 8, 12, 15]
    assert all(lv["completed_jobs"] >= 10 for lv in orch.levels)
    assert orch.levels[-1]["reach"] == "reached"
    report = json.loads((out / "report.json").read_text())
    assert report["settings"]["restore"]["ok"]
    assert {r["criterion"]: r["result"] for r in report["criteria"]}["settings restored"] == "PASS"
    md = (out / "report.md").read_text()
    assert "## Levels: throughput" in md and "## Per-account limit" in md and "## Reservation safety" in md
    assert (out / "samples.jsonl").read_text().count("\n") == len(orch.samples)


def test_levels_above_the_per_account_limit_are_never_set(tmp_path):
    original = ORIGINAL.replace("ENGINE_WORKERS_PER_ACCOUNT=15", "ENGINE_WORKERS_PER_ACCOUNT=8")
    orch, world, runtime, *_ = build(tmp_path, original=original)
    orch.run()
    assert max(world.worker_counts) == 8
    assert any("skipped" in note for note in orch.notes)
    assert parse_env(runtime.read_text())["ENGINE_WORKERS_PER_ACCOUNT"] == "8"


def test_restores_settings_when_a_reading_raises(tmp_path):
    orch, world, runtime, api, _, out = build(tmp_path)
    world.inject[15] = RuntimeError("database went away")
    assert orch.run() == 2
    assert "RuntimeError" in orch.aborted
    assert runtime.read_text() == ORIGINAL
    assert ("scan", 1, "paused") in api.calls  # paused so work does not continue unobserved
    assert (out / "error.txt").exists()
    assert json.loads((out / "settings-journal.json").read_text())["restored"] is True


def test_restores_settings_on_ctrl_c(tmp_path):
    orch, world, runtime, *_ = build(tmp_path)
    world.inject[12] = KeyboardInterrupt()
    assert orch.run() == 2
    assert orch.aborted.startswith("interrupted")
    assert runtime.read_text() == ORIGINAL


def test_throttle_storm_aborts_and_restores(tmp_path):
    orch, world, runtime, api, _, out = build(tmp_path)

    def storm(sample):
        sample["new_throttles"] = [{"kind": "rate_limited", "id": i} for i in range(3)]

    world.inject[20] = storm
    assert orch.run() == 2
    assert "throttle storm" in orch.aborted
    assert runtime.read_text() == ORIGINAL
    report = json.loads((out / "report.json").read_text())
    assert report["outcome"]["aborted"].startswith("provider throttle storm")


def test_memory_floor_abort(tmp_path):
    orch, world, runtime, *_ = build(tmp_path, cfg_kwargs={"pause_on_abort": False})
    orch.cfg.abort.min_mem_available_bytes = 8 * 2**30

    def low_memory(sample):
        sample["host"]["mem_available"] = 1 * 2**30

    world.inject[5] = low_memory
    orch.run()
    assert "memory available" in orch.aborted
    assert runtime.read_text() == ORIGINAL
    assert orch.paused_on_abort == []


def test_stops_stepping_when_the_workload_runs_out(tmp_path):
    orch, world, runtime, *_ = build(tmp_path, world_kwargs={"backlog": 30})
    assert orch.run() == 0
    assert len(orch.levels) < 5
    assert any("ran out of work" in note for note in orch.notes)
    assert runtime.read_text() == ORIGINAL


def test_adaptive_phase_sets_adaptive_mode_and_checks_the_gate(tmp_path):
    orch, world, runtime, *_ = build(
        tmp_path,
        cfg_kwargs={
            "run_levels": False,
            "adaptive": True,
            "adaptive_min": 2,
            "adaptive_max": 20,
            "adaptive_seconds": 60,
        },
    )
    assert orch.run() == 0
    assert set(world.modes) == {"adaptive"}
    assert max(world.worker_counts) == 15  # clamped to the per-account gate
    result = orch.adaptive_result
    assert result["maximum"] == 15 and result["controller"]["gate_ok"] is True
    assert any("lowered" in note for note in orch.notes)
    assert runtime.read_text() == ORIGINAL


def test_resume_check_pauses_and_resumes_the_scan(tmp_path):
    rows = {"phase": "before"}

    def step_jobs(sql):
        if rows["phase"] == "before":
            return [
                {
                    "id": 1,
                    "scan_id": 1,
                    "unit_key": "a",
                    "status": "completed",
                    "started_at": "2026-12-07 10:00:00+00",
                    "updated_at": "2026-12-07 10:01:00+00",
                }
            ]
        return [
            {
                "id": 1,
                "scan_id": 1,
                "unit_key": "a",
                "status": "completed",
                "started_at": "2026-12-07 10:00:00+00",
                "updated_at": "2026-12-07 10:01:00+00",
            },
            {
                "id": 2,
                "scan_id": 1,
                "unit_key": "b",
                "status": "completed",
                "started_at": "2026-12-07 11:00:00+00",
                "updated_at": "2026-12-07 11:01:00+00",
            },
        ]

    psql = FakePsql({"coalesce(m.kind, 'step') = 'step' AND m.scan_id": step_jobs})
    orch, world, runtime, api, _, _ = build(
        tmp_path, levels=(2, 4), cfg_kwargs={"resume_check_scan": 1, "resume_check_level": 4}, psql=psql
    )
    original_pause = orch.resume_check_pause_resume

    def pause_then_switch():
        original_pause()
        rows["phase"] = "after"

    orch.resume_check_pause_resume = pause_then_switch
    world.db_now = "2026-12-07 10:30:00+00"
    assert orch.run() == 0
    assert ("scan", 1, "paused") in api.calls and ("scan", 1, "pending") in api.calls
    report = json.loads((tmp_path / "out" / "report.json").read_text())
    assert report["resume_check"]["ok"] is True
    assert runtime.read_text() == ORIGINAL


def test_report_includes_runner_peaks_and_largest_runner(tmp_path):
    orch, world, runtime, api, containers, out = build(tmp_path, levels=(2,))
    containers.records = [
        FakeRecord(
            name="r1",
            kind="step",
            job_id=5,
            first_seen=world.clock() + 1,
            peak_bytes=300 * 2**20,
            max_anon_bytes=200 * 2**20,
            oom_kill=0,
            level=2,
            phase="levels",
        ),
        FakeRecord(
            name="r2",
            kind="assessment_job",
            job_id=6,
            first_seen=world.clock() + 2,
            peak_bytes=900 * 2**20,
            max_anon_bytes=800 * 2**20,
            oom_kill=0,
            level=2,
            phase="levels",
        ),
    ]
    orch.psql = FakePsql(
        {
            "'step'::text AS kind": [
                {"kind": "assessment_job", "id": 6, "item_type": "assessment", "item_id": 9, "detail": "validation"}
            ]
        }
    )
    orch.run()
    report = json.loads((out / "report.json").read_text())
    assert report["runner_memory"]["largest"]["peak_bytes"] == 900 * 2**20
    assert report["runner_memory"]["largest"]["item"] == "assessment:9"
    assert report["reservation"]["samples"] == 2
    assert report["levels"][0]["runner_peak_bytes"]["max"] == 900 * 2**20
    assert "Largest runner: peak 900.0 MiB" in (out / "report.md").read_text()


@pytest.mark.parametrize("journal_restored", [False])
def test_a_second_run_refuses_while_settings_are_unrestored(tmp_path, journal_restored):
    orch, world, runtime, *_ = build(tmp_path)
    (tmp_path / "out" / "settings-journal.json").write_text(json.dumps({"restored": journal_restored}))
    assert orch.run() == 2
    assert "SettingsError" in orch.aborted
    assert runtime.read_text() == ORIGINAL
    assert world.ticks == 0


def test_dry_run_prints_the_plan_and_changes_nothing(tmp_path):
    from loadtest.cli import build_parser, config_from_args, dry_run

    runtime = tmp_path / "engine-runtime.env"
    runtime.write_text(ORIGINAL)
    args = build_parser().parse_args(
        [
            "run",
            "--out",
            str(tmp_path / "out"),
            "--scan",
            "1,2",
            "--assessment",
            "7",
            "--levels",
            "2,4,20",
            "--dry-run",
            "--runtime-file",
            str(runtime),
        ]
    )
    cfg = config_from_args(args)
    assert cfg.scan_ids == [1, 2] and cfg.assessment_ids == [7] and cfg.dry_run
    world = World(runtime, Clock())
    lines = []
    assert dry_run(cfg, LocalRuntimeFile(str(runtime)), world, log=lines.append) == 0
    plan = json.loads((tmp_path / "out" / "plan.json").read_text())["plan"]
    assert plan["levels"] == [2, 4] and plan["skipped_levels"] == [20]
    assert plan["per_level_settings"]["4"]["ENGINE_WORKER_COUNT"] == 4
    assert runtime.read_text() == ORIGINAL
    assert lines[-1] == "dry run: nothing was changed"


def test_level_above_the_memory_budget_is_measured_at_the_cap(tmp_path):
    # 64 GiB host, 2 GiB reserve, 8 GiB reservation per runner: the engine allows 7 runners.
    original = ORIGINAL + "ENGINE_SCAN_RUNNER_MEMORY_RESERVATION_MB=8192\n"
    orch, world, runtime, *_ = build(tmp_path, levels=(8,), original=original)

    def capped(sample):
        sample["running_units"] = min(sample["running_units"], 7)

    for tick in range(1, 40):
        world.inject[tick] = capped
    assert orch.run() == 0
    assert orch.levels[0]["reach"].startswith("reached the memory-budget cap of 7")
    assert orch.levels[0]["memory_budget_capacity"] == 7
    assert runtime.read_text() == original
