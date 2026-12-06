#!/usr/bin/env python3
"""Subscription guard for one Claude scan or assessment, with pause and resume across
quota windows. Runs on the host as root.

Usage: claude-guard.py scan|assessment <id> <log> [caps-file]

The caps file (default /var/log/okbench/mythos/caps.env, re-read every loop) holds
  FIVE_HOUR_CAP=85   pause when the 5-hour window reaches this percentage
  WEEKLY_CAP=80      pause when the weekly window reaches this percentage
  MAX_WEEKS=2        stop instead of using more weekly windows than this
A file named PAUSE next to the caps file pauses the run until it is removed (operator
control, also used by the smoke test).

Every 30 s it reads the run's status and jobs. It STOPS the run (exit 3) when:
  - a job failed with a provider refusal, cyber-safety block, auth, policy or egress error;
  - a job's Claude usage does not include the expected model, or includes a model other
    than the expected one or a claude-haiku helper (Claude Code's background model);
  - a job's usage reports a non-null fallback_credit (usage possibly billed beyond the
    subscription).
Every 3 minutes (every minute near a cap) it refreshes the Claude account usage through
OpenKritt's usage API (no model call). At or above a cap, or after 5 failed usage reads,
it PAUSES the run: a running scan is paused, a scan in any other active status is
stopped, and an assessment is stopped. Running jobs finish and are kept; no new job
starts. It RESUMES the run (status pending) once every window is back under its cap
minus a margin, which normally means after the window reset. Pauses are appended to
<log>.pauses.jsonl. Exit 0 when the run ends by itself, 3 when the guard stopped it,
4 when someone else stopped or paused it, 5 when MAX_WEEKS weekly windows were used.
It never prints account labels, emails or credentials.
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone

API = "http://127.0.0.1:3002/api"
MODEL = "claude-mythos-5-2"
HELPER_PREFIX = "claude-haiku-"
FIVE_HOUR_MARGIN = 30  # resume only below cap - margin (after a reset usage is near 0)
WEEKLY_MARGIN = 5
BAD_ERROR = re.compile(
    r"refus|safety|cyber|not_allowlisted|egress|proxy|unauthori[sz]ed|\b401\b|\b403\b|"
    r"invalid.?grant|token.?(expired|refresh)|login|policy|access.?program",
    re.I,
)

kind, run_id, log_path, caps_path, pause_flag = "scan", 0, "/dev/null", "", ""
TABLES = []


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg):
    with open(log_path, "a") as fh:
        fh.write(f"{now()} {msg}\n")


def record_pause(entry):
    with open(log_path + ".pauses.jsonl", "a") as fh:
        fh.write(json.dumps(entry) + "\n")


def caps():
    values = {"FIVE_HOUR_CAP": 85.0, "WEEKLY_CAP": 80.0, "MAX_WEEKS": 2.0}
    try:
        for line in open(caps_path):
            key, _, value = line.strip().partition("=")
            if key in values and value:
                values[key] = float(value)
    except FileNotFoundError:
        pass
    return values


def get(path):
    with urllib.request.urlopen(API + path, timeout=60) as resp:
        return json.load(resp)


def patch(path, body):
    req = urllib.request.Request(
        API + path, data=json.dumps(body).encode(), method="PATCH", headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


def psql(sql):
    out = subprocess.run(
        [
            "docker", "exec", "-i", "open-kritt-db", "sh", "-c",
            'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -At -F"|"',
        ],
        input=sql, capture_output=True, text=True, timeout=60,
    )
    if out.returncode != 0:
        raise RuntimeError(f"psql failed: {out.stderr.strip()[:200]}")
    return [line for line in out.stdout.splitlines() if line.strip()]


def claude_quota():
    """[(window_minutes, used_percent, resets_at)] for every Claude login."""
    data = get("/accounts?refresh=1")
    rows = []
    for provider in data.get("providers") or []:
        if provider.get("id") != "claude":
            continue
        for account in provider.get("accounts") or []:
            limits = account.get("rateLimits") or {}
            for window in ("primary", "secondary"):
                entry = limits.get(window)
                if entry:
                    rows.append((int(entry.get("windowMinutes") or 0), float(entry.get("usedPercent") or 0), entry.get("resetsAt")))
    if not rows:
        raise RuntimeError("no Claude usage windows reported")
    return rows


def run_record():
    data = get(f"/{kind}s/{run_id}")
    return data.get(kind, data)


def job_checks():
    bad, models, missing, fallback, counts, evidence = [], {}, 0, 0, [], 0
    for table, key in TABLES:
        where = f"{key}={run_id}"
        rows = psql(
            f"select id||':'||left(regexp_replace(coalesce(error,''),'[\\r\\n]+',' ','g'),200) from {table} "
            f"where {where} and status='failed' order by id;"
        )
        bad += [f"{table.split('.')[1]}#{row}" for row in rows if BAD_ERROR.search(row.split(":", 1)[1] if ":" in row else row)]
        for row in psql(
            f"select k, count(*) from {table}, jsonb_object_keys(raw_token_usage->'modelUsage') k "
            f"where {where} and jsonb_typeof(raw_token_usage->'modelUsage')='object' group by k;"
        ):
            name, _, count = row.partition("|")
            models[name] = models.get(name, 0) + int(count)
        missing += int(psql(
            f"select count(*) from {table} where {where} and jsonb_typeof(raw_token_usage->'modelUsage')='object' "
            f"and not (raw_token_usage->'modelUsage' ? '{MODEL}');"
        )[0])
        evidence += int(psql(
            f"select count(*) from {table} where {where} and jsonb_typeof(raw_token_usage->'modelUsage')='object';"
        )[0])
        fallback += int(psql(
            f"select count(*) from {table} where {where} "
            f"and coalesce(jsonb_typeof(raw_token_usage->'usage'->'fallback_credit'),'null') <> 'null';"
        )[0])
        counts += [f"{table.split('.')[1][:4]}:{row}" for row in psql(
            f"select status, count(*) from {table} where {where} group by 1 order by 1;"
        )]
    return bad, models, missing, fallback, counts, evidence


def stop(reason, code=3):
    log(f"STOP: {reason}")
    try:
        result = patch(f"/{kind}s/{run_id}", {"status": "stopped"})
        log(f"{kind} status now {result.get(kind, result).get('status')}")
    except Exception as exc:  # report, never retry around it
        log(f"stop request failed: {exc}")
    sys.exit(code)


def pause(status):
    target = "paused" if kind == "scan" and status in ("running", "prewarming_cache", "post_processing") else "stopped"
    result = patch(f"/{kind}s/{run_id}", {"status": target})
    return result.get(kind, result).get("status")


def week_bucket(resets_at):
    """The day a weekly window resets, rounded: readings of one window differ by fractions of a second."""
    return round(datetime.fromisoformat(str(resets_at).replace("Z", "+00:00")).timestamp() / 86400)


def over_caps(quota, limits, margin=False):
    reasons = []
    for window, used, resets in quota:
        if window <= 300:
            cap = limits["FIVE_HOUR_CAP"] - (FIVE_HOUR_MARGIN if margin else 0)
        else:
            cap = limits["WEEKLY_CAP"] - (WEEKLY_MARGIN if margin else 0)
        if used >= cap:
            reasons.append(f"{window}m {used:g}% >= {cap:g}% (resets {resets})")
    return reasons


def main(argv):
    global kind, run_id, log_path, caps_path, pause_flag, TABLES
    kind, run_id, log_path = argv[1], int(argv[2]), argv[3]
    caps_path = argv[4] if len(argv) > 4 else "/var/log/okbench/mythos/caps.env"
    pause_flag = os.path.join(os.path.dirname(caps_path), "PAUSE")
    assert kind in ("scan", "assessment")
    TABLES = (
        [("workflows.step_metadata", "scan_id"), ("workflows.post_process_metadata", "scan_id")]
        if kind == "scan"
        else [("workflows.assessment_jobs", "assessment_id")]
    )
    limits = caps()
    log(f"guard start {kind}={run_id} model={MODEL} caps={limits}")
    paused_by_guard = None  # dict while the guard holds the run paused
    weeks_seen = set()
    last_quota, quota_failures, quota = 0.0, 0, []
    while True:
        limits = caps()
        try:
            record = run_record()
            status = record.get("status")
            bad, models, missing, fallback, counts, evidence = job_checks()
        except Exception as exc:
            log(f"status/job read failed: {exc}")
            time.sleep(30)
            continue

        near = any(
            used >= (limits["FIVE_HOUR_CAP"] if window <= 300 else limits["WEEKLY_CAP"]) - 15 for window, used, _ in quota
        )
        interval = 300 if paused_by_guard else (60 if near else 180)
        quota_note = ""
        if time.time() - last_quota >= interval:
            try:
                quota = claude_quota()
                last_quota, quota_failures = time.time(), 0
                quota_note = " quota=" + ",".join(f"{w}m:{p:g}%" for w, p, _ in quota)
                if not paused_by_guard:
                    weeks_seen.update(week_bucket(r) for w, _, r in quota if w > 300 and r)
            except Exception as exc:
                quota_failures += 1
                log(f"quota read failed ({quota_failures}): {exc}")

        other = sorted(m for m in models if m != MODEL and not m.startswith(HELPER_PREFIX))
        log(
            f"status={status} jobs=[{' '.join(counts)}] models={models} with_usage={evidence} "
            f"missing_model={missing} fallback_credit={fallback} paused_by_guard={bool(paused_by_guard)}{quota_note}"
        )
        if bad:
            stop(f"provider/egress/auth failure: {bad[:3]}")
        if other or missing:
            stop(f"unexpected model usage: other={other} jobs_without_{MODEL}={missing}")
        if fallback:
            stop(f"{fallback} job(s) report a fallback_credit: usage may be billed beyond the subscription")
        if len(weeks_seen) > limits["MAX_WEEKS"]:
            stop(f"run would use more than {limits['MAX_WEEKS']:g} weekly windows: {sorted(weeks_seen)}", code=5)

        if status in ("completed", "failed"):
            log(f"{kind} terminal: {status}")
            sys.exit(0)

        if paused_by_guard:
            if status not in ("paused", "stopped"):
                log(f"{kind} left the guard's pause by itself (status {status}); treating as external")
                sys.exit(4)
            blocking = over_caps(quota, limits, margin=True) if quota else ["usage unknown"]
            if quota_failures:
                blocking.append("usage read failing")
            if os.path.exists(pause_flag):
                blocking.append("PAUSE file present")
            if not blocking:
                result = patch(f"/{kind}s/{run_id}", {"status": "pending"})
                paused_by_guard.update(resumed_at=now(), quota_at_resume=quota)
                record_pause(paused_by_guard)
                log(f"RESUME: {kind} status now {result.get(kind, result).get('status')} after pause {paused_by_guard['paused_at']}")
                paused_by_guard = None
            time.sleep(30)
            continue

        if status in ("paused", "stopped"):
            log(f"{kind} {status} by someone else; guard exits")
            sys.exit(4)

        reasons = over_caps(quota, limits) if quota else []
        if quota_failures >= 5:
            reasons.append(f"{quota_failures} usage reads failed")
        if os.path.exists(pause_flag):
            reasons.append("PAUSE file present")
        if reasons:
            try:
                new_status = pause(status)
            except Exception as exc:
                log(f"pause request failed: {exc}")
                time.sleep(30)
                continue
            paused_by_guard = {"kind": kind, "id": run_id, "paused_at": now(), "from_status": status,
                               "reasons": reasons, "quota_at_pause": quota}
            log(f"PAUSE: {reasons}; {kind} status now {new_status}")
        time.sleep(30)


if __name__ == "__main__":
    main(sys.argv)
