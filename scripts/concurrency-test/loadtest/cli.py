"""Command line: ``run`` (levels and/or adaptive phase) and ``restore``."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import time
from pathlib import Path

from . import analysis
from .api import Api
from .cmd import CommandRunner
from .collector import Collector
from .containers import ContainerMonitor
from .orchestrator import Config, Orchestrator, adaptive_settings, level_settings, plan_levels
from .procfs import HostSampler
from .psql import Psql
from .report import write_report
from .settings import (
    LIVE_SETTINGS,
    RESTART_SETTINGS,
    DockerRuntimeFile,
    LocalRuntimeFile,
    SettingsGuard,
    effective_value,
    parse_env,
)

GIB = 1024**3


def _ids(values) -> list:
    out = []
    for value in values or []:
        for part in str(value).split(","):
            part = part.strip()
            if part:
                out.append(int(part))
    return sorted(set(out))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kritt-concurrency-test",
        description="Controlled live concurrency test over existing open-kritt work items.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="step fixed concurrency levels and/or run the adaptive phase")
    run.add_argument("--out", required=True, help="output directory (samples, journal, report)")
    run.add_argument("--scan", action="append", default=[], help="scan id(s) to drive; repeat or comma-separate")
    run.add_argument("--assessment", action="append", default=[], help="assessment id(s) to drive")
    run.add_argument("--large-scan", action="append", default=[], help="scan id(s) of large repositories")
    run.add_argument("--levels", default="2,4,8,12,15", help="fixed levels (default 2,4,8,12,15)")
    run.add_argument("--max-level", type=int, default=None, help="never go above this level")
    run.add_argument("--accounts", type=int, default=1, help="provider accounts the workload uses (default 1)")
    run.add_argument("--window-minutes", type=float, default=10.0, help="measurement window per level (default 10)")
    run.add_argument("--min-completed", type=int, default=None, help="completed jobs per level (default max(3xL, 20))")
    run.add_argument("--reach-timeout-minutes", type=float, default=10.0)
    run.add_argument("--sample-interval", type=float, default=5.0, help="seconds between samples (default 5)")
    run.add_argument("--runner-poll-interval", type=float, default=2.0, help="seconds between runner memory polls")
    run.add_argument("--status-interval", type=int, default=10, help="engine metrics interval during the test")
    run.add_argument("--max-workers-per-scan", type=int, default=0, help="ENGINE_MAX_WORKERS_PER_SCAN during the test")
    run.add_argument("--assessment-workers", type=int, default=None, help="ENGINE_ASSESSMENT_WORKERS (default: level)")
    run.add_argument("--start-items", action="store_true", help="move stopped/paused items to pending at the start")
    run.add_argument("--no-pause-on-abort", action="store_true", help="leave items running after an abort")
    run.add_argument("--resume-check-scan", type=int, default=None)
    run.add_argument("--resume-check-level", type=int, default=None)
    run.add_argument("--adaptive", action="store_true", help="run the adaptive phase after the levels")
    run.add_argument("--adaptive-only", action="store_true", help="skip the levels; run only the adaptive phase")
    run.add_argument("--adaptive-min", type=int, default=2)
    run.add_argument("--adaptive-max", type=int, default=15)
    run.add_argument("--adaptive-minutes", type=float, default=30.0)
    run.add_argument("--adaptive-interval", type=int, default=None, help="ENGINE_ADAPTIVE_INTERVAL_SECONDS")
    run.add_argument("--adaptive-fill-slots", action="store_true", help="ENGINE_QUEUED_SCANS_FILL_SLOTS=true")
    run.add_argument("--abort-throttles", type=int, default=5, help="throttles within the window that abort")
    run.add_argument(
        "--abort-refusals", type=int, default=5, help="safety/policy refusals within the window that abort"
    )
    run.add_argument("--abort-window-seconds", type=float, default=300.0)
    run.add_argument("--min-mem-available-gb", type=float, default=2.0)
    run.add_argument("--min-disk-free-gb", type=float, default=25.0)
    run.add_argument("--max-db-connections-pct", type=float, default=90.0)
    run.add_argument("--max-failure-rate", type=float, default=0.2)
    run.add_argument("--max-oom-kills", type=int, default=2)
    run.add_argument("--starvation-threshold-seconds", type=float, default=600.0)
    run.add_argument("--min-large-samples", type=int, default=20)
    _common(run)
    run.add_argument("--dry-run", action="store_true", help="print the plan and take one read-only sample")

    restore = sub.add_parser("restore", help="restore settings from a run's journal (after a hard kill)")
    restore.add_argument("--out", required=True)
    _common(restore)
    return parser


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--api-url", default="http://127.0.0.1:3002")
    parser.add_argument("--db-container", default="open-kritt-db")
    parser.add_argument("--engine-container", default="open-kritt-engine")
    parser.add_argument("--engine-runtime-path", default="/data/engine-runtime.env", help="path inside the engine")
    parser.add_argument("--runtime-file", default=None, help="host path of engine-runtime.env (instead of docker exec)")
    parser.add_argument(
        "--disk-path", default=None, help="host path whose free space is watched (default: engine data)"
    )
    parser.add_argument("--proc-root", default="/proc")
    parser.add_argument("--cgroup-root", default="/sys/fs/cgroup")


def make_store(args, runner):
    if args.runtime_file:
        return LocalRuntimeFile(args.runtime_file)
    return DockerRuntimeFile(args.engine_container, args.engine_runtime_path, runner=runner)


def engine_data_host_path(runner: CommandRunner, container: str):
    result = runner.run(
        [
            "docker",
            "inspect",
            "--format",
            '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}',
            container,
        ],
        timeout=20,
    )
    path = result.stdout.strip() if result.returncode == 0 else ""
    return path if path and Path(path).exists() else None


def config_from_args(args) -> Config:
    if not args.scan and not args.assessment:
        raise SystemExit("give at least one --scan or --assessment (existing work items)")
    if args.resume_check_scan is not None and args.resume_check_scan not in _ids(args.scan):
        raise SystemExit("--resume-check-scan must be one of the --scan ids")
    return Config(
        out_dir=args.out,
        scan_ids=_ids(args.scan),
        assessment_ids=_ids(args.assessment),
        large_scan_ids=_ids(args.large_scan),
        levels=_ids([args.levels]),
        max_level=args.max_level,
        accounts=max(1, args.accounts),
        window_seconds=args.window_minutes * 60.0,
        min_completed=args.min_completed,
        reach_timeout_seconds=args.reach_timeout_minutes * 60.0,
        sample_interval=max(1.0, args.sample_interval),
        runner_poll_interval=args.runner_poll_interval,
        status_interval=max(1, args.status_interval),
        max_workers_per_scan=max(0, args.max_workers_per_scan),
        assessment_workers=args.assessment_workers,
        start_items=args.start_items,
        pause_on_abort=not args.no_pause_on_abort,
        resume_check_scan=args.resume_check_scan,
        resume_check_level=args.resume_check_level,
        run_levels=not args.adaptive_only,
        adaptive=args.adaptive or args.adaptive_only,
        adaptive_min=max(1, args.adaptive_min),
        adaptive_max=max(1, args.adaptive_max),
        adaptive_seconds=args.adaptive_minutes * 60.0,
        adaptive_interval=args.adaptive_interval,
        adaptive_fill_slots=True if args.adaptive_fill_slots else None,
        starvation_threshold_seconds=args.starvation_threshold_seconds,
        min_large_samples=args.min_large_samples,
        abort=analysis.AbortLimits(
            throttle_events=args.abort_throttles,
            refusal_events=args.abort_refusals,
            window_seconds=args.abort_window_seconds,
            min_mem_available_bytes=int(args.min_mem_available_gb * GIB),
            min_disk_free_bytes=int(args.min_disk_free_gb * GIB),
            max_db_connections_pct=args.max_db_connections_pct,
            max_failure_rate=args.max_failure_rate,
            max_oom_kills=args.max_oom_kills,
        ),
        dry_run=args.dry_run,
    )


def dry_run(cfg: Config, store, collector, log=print) -> int:
    original = parse_env(store.read() or "")
    limit = int(effective_value("ENGINE_WORKERS_PER_ACCOUNT", original) or 15)
    run, skipped, cap = plan_levels(cfg, limit)
    plan = {
        "runtime_file": store.describe(),
        "per_account_limit": limit,
        "level_cap": cap,
        "levels": run if cfg.run_levels else [],
        "skipped_levels": skipped,
        "current": {k: original.get(k, "(default)") for k in sorted(LIVE_SETTINGS)},
        "per_level_settings": {str(lv): level_settings(cfg, lv, original) for lv in (run if cfg.run_levels else [])},
        "adaptive_settings": adaptive_settings(cfg, min(cfg.adaptive_max, cap), original) if cfg.adaptive else None,
        "restart_only": RESTART_SETTINGS,
        "abort_limits": cfg.abort.__dict__,
    }
    log(json.dumps(plan, indent=1, default=str))
    collector.start(runner_poll_interval=0)
    sample = collector.tick({"phase": "dry-run", "level": None})
    view = {
        "running_units": sample.get("running_units"),
        "items": sample.get("items"),
        "host": sample.get("host"),
        "runners": sample.get("runners"),
        "db": {k: v for k, v in (sample.get("db") or {}).items() if k != "by_app"},
        "engine_status_available": sample.get("engine") is not None,
        "reading_errors": collector.errors,
    }
    log(json.dumps(view, indent=1, default=str))
    Path(cfg.out_dir).mkdir(parents=True, exist_ok=True)
    (Path(cfg.out_dir) / "plan.json").write_text(json.dumps({"plan": plan, "sample": view}, indent=1, default=str))
    log("dry run: nothing was changed")
    return 0 if not collector.errors else 1


def _raise_interrupt(signum, frame):  # noqa: ARG001
    raise KeyboardInterrupt


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    runner = CommandRunner()
    store = make_store(args, runner)
    out = Path(args.out)
    if args.command == "restore":
        journal = out / "settings-journal.json"
        if not journal.exists():
            print(f"no journal at {journal}")
            return 1
        guard = SettingsGuard.from_journal(store, str(journal))
        if guard.restored:
            print("settings were already restored")
            return 0
        result = guard.restore()
        print(json.dumps(result, indent=1))
        return 0 if result.get("ok") else 3

    cfg = config_from_args(args)
    out.mkdir(parents=True, exist_ok=True)
    log_file = open(out / "tool.log", "a", encoding="utf-8")

    def log(message: str) -> None:
        line = f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {message}"
        print(line, flush=True)
        log_file.write(line + "\n")
        log_file.flush()

    disk_path = args.disk_path or engine_data_host_path(runner, args.engine_container) or "/"
    containers = ContainerMonitor(
        runner, cgroup_root=args.cgroup_root, service_containers=(args.engine_container, args.db_container)
    )
    psql = Psql(args.db_container, runner)
    api = Api(args.api_url)
    host = HostSampler(proc_root=args.proc_root, disk_path=disk_path)

    def emit(event):
        with open(out / "events.jsonl", "a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, default=str, sort_keys=True) + "\n")

    collector = Collector(
        psql=psql,
        api=api,
        host=host,
        containers=containers,
        scan_ids=cfg.scan_ids,
        assessment_ids=cfg.assessment_ids,
        clock=time.time,
        emit_event=emit,
        log=log,
    )
    if cfg.dry_run:
        return dry_run(cfg, store, collector, log=log)

    for signum in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, _raise_interrupt)
    guard = SettingsGuard(store, str(out / "settings-journal.json"), log=log)
    containers.start_event_watch()
    orch = Orchestrator(
        cfg,
        guard=guard,
        collector=collector,
        api=api,
        psql=psql,
        containers=containers,
        clock=time.time,
        sleep=time.sleep,
        log=log,
        report_writer=write_report,
    )
    try:
        return orch.run()
    finally:
        containers.stop_event_watch()
        log_file.close()


if __name__ == "__main__":
    sys.exit(main())
