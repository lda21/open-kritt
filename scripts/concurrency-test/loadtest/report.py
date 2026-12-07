"""report.json and report.md for one run."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import analysis
from .settings import LIVE_SETTINGS, RESTART_SETTINGS, effective_value
from .stats import fmt_bytes, fmt_num, sparkline

LIMITATIONS = [
    "Runner memory peaks come from cgroup v2 memory.peak read while each runner is alive (every poll interval). "
    "Runners are removed on exit (--rm), so growth in a runner's last seconds after the final poll is not seen; "
    "the reported peak is a lower bound. Kernels before 5.19 have no memory.peak: the highest sampled "
    "memory.current is used instead.",
    "memory.peak includes page cache, which the kernel can reclaim under pressure; memory.stat anon (also reported) "
    "is the non-reclaimable part.",
    "Root model calls are gated per account (ENGINE_WORKERS_PER_ACCOUNT), but Codex sessions may start up to "
    "ENGINE_CODEX_MAX_SUBAGENTS_PER_SESSION child agents each; real provider concurrency can be higher than the level.",
    "Provider rate limits are unpublished: zero throttling during this window does not prove headroom at other "
    "times of day or with other workloads.",
    "Scan units are not materialized before they are claimed, so a scan's queued work is inferred from its status; "
    "a scan waiting at a serial barrier (a depth that needs all previous outputs, dedupe or ranking batches) "
    "shows as 'queued work, zero running' and can look like starvation.",
    "Jain's index is computed over the mean running units of items that had work; items with little ready work "
    "cannot use a fair share, which lowers the index without any unfairness in the scheduler.",
    "Ready-job wait is only available for assessment jobs (available_at/started_at).",
    "Disk I/O is host-wide from /proc/diskstats (all whole disks); it is not attributed to containers.",
    "Work not listed with --scan/--assessment that runs at the same time still uses slots and host resources; run "
    "the test on an otherwise idle engine.",
    "The status endpoint is refreshed every ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS (set to the --status-interval "
    "during the test), so controller targets lag by up to that interval.",
]


def _fmt_s(value):
    return fmt_num(value, 1) if value is not None else "n/a"


def _pct(value):
    return f"{value:.0f}%" if value is not None else "n/a"


def _frac(value):
    return f"{value * 100:.0f}%" if value is not None else "n/a"


def build_report(orch, *, restore, integrity, resume, context) -> dict:
    cfg = orch.cfg
    original = orch.original
    levels = orch.levels
    records = [r.as_dict() for r in orch.containers.all_records()]
    large_items = {f"scan:{int(s)}" for s in cfg.large_scan_ids}
    for record in records:
        row = context.get((record["kind"], record["job_id"])) if record["job_id"] is not None else None
        if row:
            record["item"] = f"{row['item_type']}:{row['item_id']}"
            record["detail"] = row.get("detail")
    peaks = [r["peak_bytes"] for r in records if r.get("peak_bytes") and r["kind"] != "evidence"]
    large_samples = sum(1 for r in records if r.get("item") in large_items and r.get("peak_bytes"))
    host_total = max((s.get("host") or {}).get("mem_total") or 0 for s in orch.samples) if orch.samples else None
    reservation_mb = int(
        original.get("ENGINE_SCAN_RUNNER_MEMORY_RESERVATION_MB")
        or original.get("ENGINE_SCAN_RUNNER_MEMORY_MB")
        or effective_value("ENGINE_SCAN_RUNNER_MEMORY_MB", original)
    )
    hard_cap_mb = int(effective_value("ENGINE_SCAN_RUNNER_MEMORY_MB", original) or 0)
    max_conc = max(
        [lv["level"] for lv in levels] + ([orch.adaptive_result["maximum"]] if orch.adaptive_result else []) or [0]
    )
    reservation = analysis.reservation_analysis(
        peaks,
        reservation_mb=reservation_mb,
        hard_cap_mb=hard_cap_mb,
        host_total_bytes=host_total or None,
        reserve_gb=float(effective_value("ENGINE_MEMORY_RESERVE_GB", original) or 2),
        max_concurrency=max_conc,
        large_repo_samples=large_samples,
        min_large_samples=cfg.min_large_samples,
    )
    advice = analysis.account_limit_advice(levels, current_limit=orch.per_account_limit)
    largest = max(records, key=lambda r: r.get("peak_bytes") or 0) if records else None
    starvation = [lv["fairness"]["longest_starvation_seconds"] for lv in levels]
    if orch.adaptive_result:
        starvation.append(orch.adaptive_result["fairness"]["longest_starvation_seconds"])
    starvation = [s for s in starvation if s is not None]
    db_pcts = [lv.get("db_connections_pct_max") for lv in levels]
    if orch.adaptive_result:
        db_pcts.append(orch.adaptive_result.get("db_connections_pct_max"))
    db_pcts = [p for p in db_pcts if p is not None]
    gate_ok = (orch.adaptive_result or {}).get("controller", {}).get("gate_ok") if orch.adaptive_result else None
    ooms = orch.containers.oom_kills()
    crit = analysis.criteria(
        integrity_ok=None if integrity is None else integrity["ok"],
        oom_kills=ooms,
        longest_starvation_seconds=round(max(starvation), 1) if starvation else None,
        starvation_threshold_seconds=cfg.starvation_threshold_seconds,
        db_connections_pct_max=round(max(db_pcts), 1) if db_pcts else None,
        settings_restored=bool(restore.get("ok")),
        gate_ok=gate_ok,
        resume_ok=None if resume is None else resume["ok"],
    )
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "workload": {
            "scans": cfg.scan_ids,
            "assessments": cfg.assessment_ids,
            "large_scans": cfg.large_scan_ids,
            "started_items": orch.started_items,
        },
        "outcome": {"aborted": orch.aborted, "paused_on_abort": orch.paused_on_abort, "notes": orch.notes},
        "settings": {
            "store": orch.guard.store.describe(),
            "changed_keys": orch.guard.touched,
            "restore": restore,
            "per_account_limit": orch.per_account_limit,
            "accounts": cfg.accounts,
        },
        "criteria": crit,
        "levels": levels,
        "adaptive": orch.adaptive_result,
        "runner_memory": {
            "runners": len(records),
            "oom_kills": ooms,
            "sigkill_exits": orch.containers.sigkill_exits(),
            "largest": largest,
            "oom_events": orch.containers.events[:50],
            "services_peak_bytes": {k: v.get("peak") for k, v in orch.containers.services.items()},
        },
        "reservation": reservation,
        "account_advice": advice,
        "integrity": integrity,
        "resume_check": resume,
        "collector_errors": orch.collector.errors,
        "limitations": LIMITATIONS,
    }


def render_markdown(report: dict) -> str:
    out = []
    w = out.append
    w("# Concurrency test report\n")
    w(
        f"Generated {report['generated_at']}. Workload: scans {report['workload']['scans'] or '-'}, "
        f"assessments {report['workload']['assessments'] or '-'}.\n"
    )
    outcome = report["outcome"]
    w(f"**Outcome:** {'ABORTED: ' + outcome['aborted'] if outcome['aborted'] else 'completed'}\n")
    if outcome["paused_on_abort"]:
        w(
            f"Paused/stopped after the abort: {', '.join(outcome['paused_on_abort'])}. Resume them in the UI or with "
            '`PATCH /api/scans/<id> {"status":"pending"}`.\n'
        )
    restore = report["settings"]["restore"]
    w(f"**Settings restored:** {'yes' if restore.get('ok') else 'NO'} ({restore.get('method')}).\n")

    w("## Pass / fail\n")
    w("| Criterion | Result | Detail |\n| --- | --- | --- |")
    for row in report["criteria"]:
        w(f"| {row['criterion']} | {row['result']} | {row['detail']} |")
    w("")

    levels = report["levels"]
    if levels:
        w("## Levels: throughput\n")
        w(
            "| Level | Reach | Completed | Jobs/min | Duration avg / p50 / p95 s | Running avg / max | Runners max | Failure rate |"
        )
        w("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for lv in levels:
            d = lv["job_duration_seconds"]
            r = lv["running_units"]
            w(
                f"| {lv['level']} | {lv['reach']} | {lv['completed_jobs']} | {lv['throughput_jobs_per_min']:.2f} | "
                f"{_fmt_s(d['avg'])} / {_fmt_s(d['p50'])} / {_fmt_s(d['p95'])} | {_fmt_s(r['avg'])} / {fmt_num(r['max'], 0)} | "
                f"{fmt_num(lv['runner_containers']['max'], 0)} | {_frac(lv['failure_rate'])} |"
            )
        w("\n## Levels: host\n")
        w(
            "| Level | CPU p50 / p95 | Load/CPU max | Mem avail min | Swap max | Disk free min | IOPS avg / max | "
            "Read / write MB/s max | Disk util avg / max | PSI cpu / mem / io max |"
        )
        w("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for lv in levels:
            w(
                f"| {lv['level']} | {_pct(lv['cpu_pct_p50'])} / {_pct(lv['cpu_pct_p95'])} | {fmt_num(lv['load1_per_cpu_max'], 2)} | "
                f"{fmt_bytes(lv['mem_available_min_bytes'])} ({_frac(lv['mem_available_fraction_min'])}) | "
                f"{fmt_bytes(lv['swap_used_max_bytes'])} | {fmt_bytes(lv['disk_free_min_bytes'])} | "
                f"{fmt_num(lv['disk_iops_avg'], 0)} / {fmt_num(lv['disk_iops_max'], 0)} | "
                f"{fmt_num(lv['disk_read_mb_s_max'])} / {fmt_num(lv['disk_write_mb_s_max'])} | "
                f"{_pct(lv['disk_util_pct_avg'])} / {_pct(lv['disk_util_pct_max'])} | "
                f"{fmt_num(lv['psi_cpu_some_max'])} / {fmt_num(lv['psi_memory_some_max'])} / {fmt_num(lv['psi_io_some_max'])} |"
            )
        w("\n## Levels: runners, provider, fairness, database\n")
        w(
            "| Level | Runner peak p50 / p95 / max | OOM | Engine / DB peak | Throttles (kinds) | Recovery s | Refusals | "
            "Deferrals | Backoff s | Jain | Longest starvation s | Max ready wait s | DB conns max (%) |"
        )
        w("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for lv in levels:
            p = lv["runner_peak_bytes"]
            sp = lv.get("service_peak_bytes") or {}
            rec = [b["recover_seconds"] for b in lv["throttle_bursts"] if b.get("recover_seconds") is not None]
            f = lv["fairness"]
            w(
                f"| {lv['level']} | {fmt_bytes(p['p50'])} / {fmt_bytes(p['p95'])} / {fmt_bytes(p['max'])} | {lv['oom_kills']} | "
                f"{fmt_bytes(sp.get('open-kritt-engine'))} / {fmt_bytes(sp.get('open-kritt-db'))} | "
                f"{lv['throttle_events']} {json.dumps(lv['throttles_by_kind']) if lv['throttles_by_kind'] else ''} | "
                f"{fmt_num(max(rec), 0) if rec else 'n/a'} | {lv['refusals']} | {lv['rate_limit_deferrals']} | "
                f"{fmt_num(lv['backoff_seconds'], 0)} | {fmt_num(f['jain_index'], 2)} | "
                f"{fmt_num(f['longest_starvation_seconds'], 0)} | {fmt_num(f['max_ready_job_wait_seconds'], 0)} | "
                f"{fmt_num(lv['db_connections_max'], 0)} ({_pct(lv['db_connections_pct_max'])}) |"
            )
        w("\n## Sparklines (per level, sample by sample)\n")
        w("```")
        for lv in levels:
            s = lv["series"]
            w(f"L{lv['level']:<3} running  {sparkline(s['running_units'], low=0)}")
            w(f"     cpu%     {sparkline(s['cpu_pct'], low=0, high=100)}")
            w(f"     mem free {sparkline(s['mem_available'], low=0)}")
        w("```\n")

    rm = report["runner_memory"]
    w("## Runner memory\n")
    w(
        f"{rm['runners']} runner containers measured; OOM kills: {rm['oom_kills']}; exits with code 137: {rm['sigkill_exits']}."
    )
    largest = rm.get("largest")
    if largest:
        w(
            f"Largest runner: peak {fmt_bytes(largest.get('peak_bytes'))} (anon {fmt_bytes(largest.get('max_anon_bytes'))}), "
            f"{largest.get('kind')} job {largest.get('job_id')} of {largest.get('item', 'unknown item')} "
            f"({largest.get('detail') or 'no detail'}), level {largest.get('level')}, phase {largest.get('phase')}."
        )
    services = rm.get("services_peak_bytes") or {}
    if services:
        w("Service container peaks: " + ", ".join(f"{k} {fmt_bytes(v)}" for k, v in services.items()) + ".")
    w("")

    res = report["reservation"]
    w("## Reservation safety\n")
    w(f"Recommendation: **{res['recommendation']}**{'' if res.get('conclusive') else ' (provisional)'}.\n")
    for line in res["lines"]:
        w(f"- {line}")
    w("")

    adv = report["account_advice"]
    w("## Per-account limit\n")
    w("| Level | Jobs/min | Per job | Marginal per added job | Scaling efficiency |\n| --- | --- | --- | --- | --- |")
    for row in adv["table"]:
        w(
            f"| {row['level']} | {fmt_num(row['throughput_jobs_per_min'], 2)} | {fmt_num(row['per_job'], 3)} | "
            f"{fmt_num(row['marginal_per_added_job'], 3)} | {_frac(row['scaling_efficiency'])} |"
        )
    w("")
    for check in adv["checks"]:
        w(f"- {'ok' if check['ok'] else 'NOT MET'}: {check['check']} ({check['detail']})")
    w(f"\n**{adv['verdict']}**\n")

    ad = report.get("adaptive")
    if ad:
        c = ad["controller"]
        w("## Adaptive phase\n")
        w(
            f"Minimum {ad['minimum']}, maximum {ad['maximum']}, {ad['completed_jobs']} jobs, "
            f"{ad['throughput_jobs_per_min']:.2f}/min, ramp to maximum: {fmt_num(c.get('ramp_to_max_seconds'), 0)} s, "
            f"target range {c.get('target_min')}..{c.get('target_max')}."
        )
        w(
            f"Controller states: {json.dumps(c.get('states', {}))}. Pressure reasons: {json.dumps(c.get('pressure_reasons', {}))}."
        )
        for reaction in c.get("throttle_reactions", [])[:20]:
            w(
                f"- throttle: target {reaction['target_before']}, lowered after {fmt_num(reaction['reaction_seconds'], 0)} s, "
                f"recovered after {fmt_num(reaction['recover_seconds'], 0)} s"
            )
        w(
            f"Per-account gate: max active {json.dumps(c.get('gate_active_max', {}))}, peak since engine start "
            f"{json.dumps(c.get('gate_peak_since_engine_start', {}))}, never exceeded: {c.get('gate_ok')}."
        )
        w(
            f"Fairness: Jain {fmt_num(ad['fairness']['jain_index'], 2)}, longest starvation "
            f"{fmt_num(ad['fairness']['longest_starvation_seconds'], 0)} s."
        )
        s = ad["series"]
        w("```")
        w(f"target   {sparkline(s['target'], low=0)}")
        w(f"running  {sparkline(s['running_units'], low=0)}")
        w("```\n")

    integ = report.get("integrity")
    w("## Integrity\n")
    if integ is None:
        w("Not checked (see notes).\n")
    else:
        w(f"Result: **{'ok' if integ['ok'] else 'PROBLEMS'}**; totals {json.dumps(integ['totals'])}.")
        if integ["problems_by_type"]:
            w(f"Problems by type: {json.dumps(integ['problems_by_type'])}.")
            for problem in integ["problems"][:30]:
                w(f"- {problem['type']}: {problem['item']} {problem['unit']} {problem['detail']}")
        for warning in integ["warnings"][:20]:
            w(f"- warning: {warning}")
        w("")
    resume = report.get("resume_check")
    if resume:
        w(
            f"Resume check on scan {resume['scan_id']}: **{'ok' if resume['ok'] else 'FAILED'}** "
            f"({resume['units_completed_before']} units completed before the pause, {resume['units_running_at_pause']} "
            f"running at it; re-run: {resume['rerun_units'] or 'none'}; lost: {resume['lost_units'] or 'none'}).\n"
        )

    st = report["settings"]
    w("## Settings\n")
    w(
        f"Changed through {st['store']}: {json.dumps(st['changed_keys'])} (original values; null means absent). "
        f"Per-account limit {st['per_account_limit']} x {st['accounts']} account(s) was never changed.\n"
    )
    w("| Live setting | Read by |\n| --- | --- |")
    for key, where in LIVE_SETTINGS.items():
        w(f"| `{key}` | {where} |")
    w("\n| Needs a restart | Why |\n| --- | --- |")
    for key, where in RESTART_SETTINGS.items():
        w(f"| `{key}` | {where} |")
    w("")
    if outcome["notes"] or report.get("collector_errors"):
        w("## Notes\n")
        for note in outcome["notes"]:
            w(f"- {note}")
        for source, error in (report.get("collector_errors") or {}).items():
            w(f"- reading {source} failed at least once: {error}")
        w("")
    w("## Limitations\n")
    for line in report["limitations"]:
        w(f"- {line}")
    return "\n".join(out) + "\n"


def write_report(orch, *, restore, integrity, resume, context) -> dict:
    report = build_report(orch, restore=restore, integrity=integrity, resume=resume, context=context)
    out = Path(orch.cfg.out_dir)
    (out / "report.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    (out / "report.md").write_text(render_markdown(report), encoding="utf-8")
    runners = out / "runners.jsonl"
    with open(runners, "w", encoding="utf-8") as handle:
        for record in orch.containers.all_records():
            handle.write(json.dumps(record.as_dict(), default=str) + "\n")
    orch.log(f"report: {out / 'report.md'}")
    return report
