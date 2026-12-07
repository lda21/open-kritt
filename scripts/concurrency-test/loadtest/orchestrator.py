"""Level stepping, the adaptive phase, the resume check, aborts and the final report."""

from __future__ import annotations

import json
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from . import analysis, integrity, queries
from .collector import remaining_work
from .settings import ENGINE_DEFAULTS, effective_value
from .summary import adaptive_analysis, summarize_window


class AbortRun(RuntimeError):
    pass


def shielded(fn):
    """Run ``fn`` with Ctrl-C, SIGTERM and SIGHUP ignored (main thread only)."""

    import signal
    import threading

    if threading.current_thread() is not threading.main_thread():
        return fn()
    saved = {}
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        signum = getattr(signal, name, None)
        if signum is not None:
            saved[signum] = signal.signal(signum, signal.SIG_IGN)
    try:
        return fn()
    finally:
        for signum, handler in saved.items():
            signal.signal(signum, handler)


def restore_with_retries(guard, sleep, log, attempts: int = 4) -> dict:
    last = None
    for attempt in range(1, attempts + 1):
        try:
            return guard.restore()
        except Exception as exc:  # noqa: BLE001 - keep trying, then tell the operator
            last = exc
            log(f"settings restore attempt {attempt} failed: {type(exc).__name__}: {str(exc)[:200]}")
            sleep(2.0 * attempt)
    return {
        "ok": False,
        "method": f"restore failed ({type(last).__name__}); run the restore command with the same --out",
        "mismatches": [],
    }


@dataclass
class Config:
    out_dir: str
    scan_ids: list = field(default_factory=list)
    assessment_ids: list = field(default_factory=list)
    large_scan_ids: list = field(default_factory=list)
    levels: list = field(default_factory=lambda: [2, 4, 8, 12, 15])
    max_level: Optional[int] = None
    accounts: int = 1
    window_seconds: float = 600.0
    min_completed: Optional[int] = None  # None: max(3 x level, 20)
    reach_timeout_seconds: float = 600.0
    sample_interval: float = 5.0
    runner_poll_interval: float = 2.0
    status_interval: int = 10
    max_workers_per_scan: int = 0
    assessment_workers: Optional[int] = None  # None: the level
    start_items: bool = False
    pause_on_abort: bool = True
    resume_check_scan: Optional[int] = None
    resume_check_level: Optional[int] = None
    resume_drain_timeout_seconds: float = 900.0
    run_levels: bool = True
    adaptive: bool = False
    adaptive_min: int = 2
    adaptive_max: int = 15
    adaptive_seconds: float = 1800.0
    adaptive_interval: Optional[int] = None
    adaptive_fill_slots: Optional[bool] = None
    starvation_threshold_seconds: float = 600.0
    min_large_samples: int = 20
    abort: analysis.AbortLimits = field(default_factory=analysis.AbortLimits)
    dry_run: bool = False


def target_jobs(cfg: Config, level: int) -> int:
    return cfg.min_completed if cfg.min_completed is not None else max(3 * level, 20)


def plan_levels(cfg: Config, per_account_limit: int) -> tuple:
    """Levels to run and the ones skipped because they would exceed a limit."""

    cap = per_account_limit * max(1, cfg.accounts)
    if cfg.max_level is not None:
        cap = min(cap, cfg.max_level)
    run = sorted({int(x) for x in cfg.levels if int(x) > 0 and int(x) <= cap})
    skipped = sorted({int(x) for x in cfg.levels if int(x) > cap})
    return run, skipped, cap


def level_settings(cfg: Config, level: int, original: dict) -> dict:
    settings = {
        "ENGINE_CONCURRENCY_MODE": "fixed",
        "ENGINE_WORKER_COUNT": level,
        "ENGINE_MAX_WORKERS_PER_SCAN": cfg.max_workers_per_scan,
        "ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS": cfg.status_interval,
    }
    if cfg.scan_ids:
        current = int(effective_value("ENGINE_MAX_CONCURRENT_SCANS", original) or 1)
        settings["ENGINE_MAX_CONCURRENT_SCANS"] = max(current, len(cfg.scan_ids))
    if cfg.assessment_ids:
        settings["ENGINE_ASSESSMENT_WORKERS"] = cfg.assessment_workers if cfg.assessment_workers is not None else level
    return settings


def adaptive_settings(cfg: Config, maximum: int, original: dict) -> dict:
    settings = {
        "ENGINE_CONCURRENCY_MODE": "adaptive",
        "ENGINE_WORKER_COUNT": maximum,
        "ENGINE_ADAPTIVE_MIN_WORKERS": min(cfg.adaptive_min, maximum),
        "ENGINE_MAX_WORKERS_PER_SCAN": cfg.max_workers_per_scan,
        "ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS": cfg.status_interval,
    }
    if cfg.scan_ids:
        current = int(effective_value("ENGINE_MAX_CONCURRENT_SCANS", original) or 1)
        settings["ENGINE_MAX_CONCURRENT_SCANS"] = max(current, len(cfg.scan_ids))
    if cfg.assessment_ids:
        settings["ENGINE_ASSESSMENT_WORKERS"] = (
            cfg.assessment_workers if cfg.assessment_workers is not None else maximum
        )
    if cfg.adaptive_interval:
        settings["ENGINE_ADAPTIVE_INTERVAL_SECONDS"] = cfg.adaptive_interval
    if cfg.adaptive_fill_slots is not None:
        settings["ENGINE_QUEUED_SCANS_FILL_SLOTS"] = "true" if cfg.adaptive_fill_slots else "false"
    return settings


def memory_capacity(original: dict, host_total: Optional[int], configured: int) -> Optional[int]:
    """The engine's memory budget (memory_budget.calculate_memory_capacity)."""

    if not host_total:
        return None
    reservation_mb = int(
        original.get("ENGINE_SCAN_RUNNER_MEMORY_RESERVATION_MB")
        or original.get("ENGINE_SCAN_RUNNER_MEMORY_MB")
        or ENGINE_DEFAULTS["ENGINE_SCAN_RUNNER_MEMORY_MB"]
    )
    reserve_gb = float(effective_value("ENGINE_MEMORY_RESERVE_GB", original) or 2)
    if reservation_mb <= 0:
        return configured
    return min(configured, max(0, int(host_total - reserve_gb * 1024**3)) // (reservation_mb * 1024**2))


class Orchestrator:
    def __init__(
        self,
        cfg: Config,
        *,
        guard,
        collector,
        api,
        psql,
        containers,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
        log: Callable[[str], None] = print,
        report_writer=None,
    ):
        self.cfg = cfg
        self.guard = guard
        self.collector = collector
        self.api = api
        self.psql = psql
        self.containers = containers
        self.clock = clock
        self.sleep = sleep
        self.log = log
        self.report_writer = report_writer
        self.out = Path(cfg.out_dir)
        self.samples: list = []
        self.levels: list = []
        self.adaptive_result: Optional[dict] = None
        self.aborted: Optional[str] = None
        self.started_items: list = []
        self.paused_on_abort: list = []
        self.resume: Optional[dict] = None
        self.notes: list = []
        self.original: dict = {}
        self.per_account_limit = 15
        self.abort_state = analysis.AbortState()
        self._samples_file = None
        self.phase_context = {"phase": "setup", "level": None}

    # -- utilities ---------------------------------------------------------------------

    def _write_jsonl(self, name: str, record: dict) -> None:
        with open(self.out / name, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, default=str, sort_keys=True) + "\n")

    def tick(self) -> dict:
        self.containers.context = dict(self.phase_context)
        sample = self.collector.tick(dict(self.phase_context))
        self.samples.append(sample)
        record = {k: v for k, v in sample.items() if k not in ("new_finished",)}
        record["new_finished"] = len(sample.get("new_finished") or [])
        self._write_jsonl("samples.jsonl", record)
        now = sample["t"]
        self.abort_state.throttles.extend(now for _ in sample.get("new_throttles") or [])
        self.abort_state.refusals.extend(now for _ in sample.get("new_refusals") or [])
        for finished in sample.get("new_job_finished") or []:
            self.abort_state.finished += 1
            if finished.get("status") == "failed":
                self.abort_state.failed += 1
        reason = analysis.check_abort(self.cfg.abort, self.abort_state, sample, now)
        if reason:
            raise AbortRun(reason)
        return sample

    def wait(self) -> None:
        self.sleep(self.cfg.sample_interval)

    # -- phases ------------------------------------------------------------------------

    def begin(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        self.original = self.guard.begin()
        self.per_account_limit = int(effective_value("ENGINE_WORKERS_PER_ACCOUNT", self.original) or 15)
        self.collector.start(self.cfg.runner_poll_interval)
        if self.cfg.start_items:
            self._start_items()

    def _start_items(self) -> None:
        for scan_id in self.cfg.scan_ids:
            status = self.api.scan(scan_id).get("status")
            if status in ("stopped", "paused"):
                self.api.set_scan_status(scan_id, "pending")
                self.started_items.append(f"scan:{scan_id} ({status} -> pending)")
        for assessment_id in self.cfg.assessment_ids:
            status = self.api.assessment(assessment_id).get("status")
            if status == "stopped":
                self.api.set_assessment_status(assessment_id, "pending")
                self.started_items.append(f"assessment:{assessment_id} (stopped -> pending)")
        for line in self.started_items:
            self.log(f"started {line}")

    def run_level(self, level: int) -> bool:
        """Run one level; returns False when the workload has no work left."""

        cfg = self.cfg
        self.phase_context = {"phase": "levels", "level": level}
        self.guard.apply(level_settings(cfg, level, self.original))
        self.log(f"level {level}: fixed mode, ENGINE_WORKER_COUNT={level}")
        start = self.clock()
        reached_at = None
        reach_note = None
        target = target_jobs(cfg, level)
        completed = 0
        resume_done = False
        max_running = 0
        while True:
            sample = self.tick()
            now = sample["t"]
            running = sample.get("running_units") or 0
            max_running = max(max_running, running)
            items = sample.get("items") or {}
            work_left = remaining_work(items) if items else True
            queued = any(i.get("has_queued_work") for i in items.values())
            if reached_at is None:
                capacity = memory_capacity(self.original, (sample.get("host") or {}).get("mem_total"), level)
                reachable = level if capacity is None else max(1, min(level, capacity))
                if running >= level:
                    reached_at, reach_note = now, "reached"
                elif running >= reachable:
                    reached_at, reach_note = now, f"reached the memory-budget cap of {reachable} runners"
                elif items and not queued:
                    reached_at, reach_note = now, f"work-limited: no queued work (running {running})"
                elif now - start >= cfg.reach_timeout_seconds:
                    reached_at, reach_note = (
                        now,
                        f"not reached within {cfg.reach_timeout_seconds:.0f}s (max running {max_running})",
                    )
                if reached_at is not None:
                    self.log(f"level {level}: {reach_note}; measuring")
            else:
                completed += sum(1 for f in sample.get("new_finished") or [] if f.get("status") == "completed")
                if (
                    not resume_done
                    and cfg.resume_check_scan is not None
                    and cfg.resume_check_level == level
                    and (completed >= target / 2 or now - reached_at >= cfg.window_seconds / 2)
                ):
                    resume_done = True
                    self.resume_check_pause_resume()
                    continue
                if completed >= target or now - reached_at >= cfg.window_seconds:
                    break
            if items and not work_left:
                self.log(f"level {level}: the workload has no work left")
                self._finish_level(level, start, reached_at or now, now, reach_note or "workload finished", target)
                return False
            self.wait()
        self._finish_level(level, start, reached_at, self.clock(), reach_note, target)
        return True

    def _finish_level(self, level, start, reached_at, end, note, target) -> None:
        summary = summarize_window(
            samples=self.samples,
            finished=self.collector.finished,
            audit=self.collector.audit,
            runners=[r.as_dict() for r in self.containers.all_records()],
            start=start,
            end=end,
            measure_start=reached_at,
        )
        capacity = memory_capacity(self.original, summary.get("mem_total_bytes"), level)
        entry = {
            "level": level,
            "start": start,
            "reached_at": reached_at,
            "end": end,
            "reach": note,
            "target_completed_jobs": target,
            "memory_budget_capacity": capacity,
            **summary,
        }
        if capacity is not None and capacity < level:
            entry["reach"] = f"{note}; engine memory budget allows only {capacity} runners"
        self.levels.append(entry)
        self._write_jsonl("levels.jsonl", {k: v for k, v in entry.items() if k != "series"})
        self.log(
            f"level {level}: {entry['completed_jobs']} jobs, {entry['throughput_jobs_per_min']:.2f}/min, "
            f"throttles {entry['throttle_events']}, refusals {entry['refusals']}"
        )

    def run_adaptive(self) -> None:
        cfg = self.cfg
        cap = self.per_account_limit * max(1, cfg.accounts)
        maximum = min(cfg.adaptive_max, cap)
        if maximum < cfg.adaptive_max:
            self.notes.append(f"adaptive maximum lowered from {cfg.adaptive_max} to {maximum} (per-account gate)")
        self.phase_context = {"phase": "adaptive", "level": None}
        self.guard.apply(adaptive_settings(cfg, maximum, self.original))
        self.log(f"adaptive phase: minimum {min(cfg.adaptive_min, maximum)}, maximum {maximum}")
        start = self.clock()
        first_index = len(self.samples)
        while True:
            sample = self.tick()
            items = sample.get("items") or {}
            if items and not remaining_work(items):
                self.log("adaptive phase: the workload has no work left")
                break
            if sample["t"] - start >= cfg.adaptive_seconds:
                break
            self.wait()
        end = self.clock()
        phase_samples = self.samples[first_index:]
        summary = summarize_window(
            samples=self.samples,
            finished=self.collector.finished,
            audit=self.collector.audit,
            runners=[r.as_dict() for r in self.containers.all_records()],
            start=start,
            end=end,
        )
        throttle_times = [s["t"] for s in phase_samples for _ in s.get("new_throttles") or []]
        self.adaptive_result = {
            "minimum": min(cfg.adaptive_min, maximum),
            "maximum": maximum,
            "start": start,
            "end": end,
            **summary,
            "controller": adaptive_analysis(phase_samples, maximum, throttle_times),
        }

    # -- resume check --------------------------------------------------------------------

    def _unit_states(self, scan_id: int) -> dict:
        rows = self.psql.query(queries.integrity_step_jobs([scan_id])) + self.psql.query(
            queries.integrity_post_jobs([scan_id])
        )
        states: dict = {}
        for row in sorted(rows, key=lambda r: int(r["id"])):
            key = row["unit_key"]
            previous = states.get(key)
            if previous != "completed":
                states[key] = row["status"]
        return states

    def resume_check_pause_resume(self) -> None:
        scan_id = int(self.cfg.resume_check_scan)
        self.log(f"resume check: pausing scan {scan_id}")
        paused_at = self.collector.db_now
        self.api.set_scan_status(scan_id, "paused")
        deadline = self.clock() + self.cfg.resume_drain_timeout_seconds
        drained = False
        while self.clock() < deadline:
            self.wait()
            sample = self.tick()
            item = (sample.get("items") or {}).get(f"scan:{scan_id}") or {}
            if item.get("running", 0) == 0:
                drained = True
                break
        before = self._unit_states(scan_id)
        self.api.set_scan_status(scan_id, "pending")
        resumed_at = self.collector.db_now
        self.log(f"resume check: resumed scan {scan_id} ({'drained' if drained else 'drain timed out'})")
        self.resume = {
            "scan_id": scan_id,
            "before": before,
            "paused_at": paused_at,
            "resumed_at": resumed_at,
            "drained": drained,
        }

    def finish_resume_check(self) -> Optional[dict]:
        if not self.resume:
            return None
        scan_id = self.resume["scan_id"]
        rows = self.psql.query(queries.integrity_step_jobs([scan_id])) + self.psql.query(
            queries.integrity_post_jobs([scan_id])
        )
        result = integrity.resume_check(
            self.resume["before"], rows, self.resume["paused_at"], self.resume["resumed_at"]
        )
        result["scan_id"] = scan_id
        result["drained_before_resume"] = self.resume["drained"]
        return result

    # -- end of run --------------------------------------------------------------------

    def pause_items(self) -> None:
        for scan_id in self.cfg.scan_ids:
            try:
                status = self.api.scan(scan_id).get("status")
                if status in ("running", "prewarming_cache", "post_processing"):
                    self.api.set_scan_status(scan_id, "paused")
                    self.paused_on_abort.append(f"scan:{scan_id}")
                elif status in ("queued", "pending", "rate_limited"):
                    self.api.set_scan_status(scan_id, "stopped")
                    self.paused_on_abort.append(f"scan:{scan_id} (stopped; resume with status pending)")
            except Exception as exc:  # noqa: BLE001
                self.notes.append(f"could not pause scan {scan_id}: {type(exc).__name__}")
        for assessment_id in self.cfg.assessment_ids:
            try:
                status = self.api.assessment(assessment_id).get("status")
                if status in ("pending", "running"):
                    self.api.set_assessment_status(assessment_id, "stopped")
                    self.paused_on_abort.append(f"assessment:{assessment_id}")
            except Exception as exc:  # noqa: BLE001
                self.notes.append(f"could not stop assessment {assessment_id}: {type(exc).__name__}")

    def integrity_report(self) -> dict:
        cfg = self.cfg
        items = self.psql.query(queries.integrity_items(cfg.scan_ids, cfg.assessment_ids))
        missing = len(cfg.scan_ids) + len(cfg.assessment_ids) - len(items)
        if missing:
            self.notes.append(f"{missing} work item(s) were not found in the database")
        if not items:
            return None
        results = []
        for item in items:
            if item["item_type"] == "scan":
                sid = int(item["item_id"])
                results.append(
                    integrity.check_scan_units(
                        item,
                        self.psql.query(queries.integrity_step_jobs([sid])),
                        self.psql.query(queries.integrity_post_jobs([sid])),
                        self.psql.query(queries.integrity_step_results([sid])),
                        self.psql.query(queries.integrity_vulnerabilities([sid])),
                    )
                )
            else:
                aid = int(item["item_id"])
                results.append(
                    integrity.check_assessment_jobs(item, self.psql.query(queries.integrity_assessment_jobs([aid])))
                )
        attempts = self.psql.query(
            queries.audit_attempts(cfg.scan_ids, cfg.assessment_ids, since_id=self.collector.audit_start_id)
        )
        return integrity.combine(results, integrity.reruns_after_success(attempts))

    def runner_context(self) -> dict:
        records = [r.as_dict() for r in self.containers.all_records()]
        ids = {"step": set(), "post_process": set(), "assessment_job": set()}
        for record in records:
            if record["kind"] in ids and record["job_id"] is not None:
                ids[record["kind"]].add(record["job_id"])
        if not any(ids.values()):
            return {}
        rows = self.psql.query(queries.runner_context(ids["step"], ids["post_process"], ids["assessment_job"]))
        return {(row["kind"], int(row["id"])): row for row in rows}

    def run(self) -> int:
        failure = None
        try:
            self.begin()
            if self.cfg.run_levels:
                run, skipped, cap = plan_levels(self.cfg, self.per_account_limit)
                if skipped:
                    self.notes.append(
                        f"levels {skipped} skipped: above the per-account gate x accounts or --max-level ({cap})"
                    )
                for level in run:
                    if not self.run_level(level):
                        rest = [lv for lv in run if lv > level]
                        if rest:
                            self.notes.append(f"levels {rest} not run: the workload ran out of work")
                        break
            if self.cfg.adaptive:
                self.run_adaptive()
        except AbortRun as exc:
            self.aborted = str(exc)
            self.log(f"ABORT: {exc}")
        except KeyboardInterrupt:
            self.aborted = "interrupted by the operator or a signal"
            self.log("interrupted")
        except Exception as exc:  # noqa: BLE001 - always restore and report
            self.aborted = f"error: {type(exc).__name__}: {str(exc)[:300]}"
            failure = traceback.format_exc()
            self.log(f"ERROR: {self.aborted}")
        finally:
            restore = shielded(lambda: restore_with_retries(self.guard, self.sleep, self.log))
            if self.aborted and self.cfg.pause_on_abort and self.guard.touched:
                self.pause_items()
            self.collector.stop()
        if failure:
            (self.out / "error.txt").write_text(failure, encoding="utf-8")
        integrity_result = None
        resume_result = None
        context = {}
        try:
            integrity_result = self.integrity_report()
            resume_result = self.finish_resume_check()
            context = self.runner_context()
        except Exception as exc:  # noqa: BLE001
            self.notes.append(f"end-of-run database checks failed: {type(exc).__name__}: {str(exc)[:200]}")
        if self.report_writer is not None:
            self.report_writer(self, restore=restore, integrity=integrity_result, resume=resume_result, context=context)
        return 0 if restore.get("ok") and not self.aborted else (3 if not restore.get("ok") else 2)
