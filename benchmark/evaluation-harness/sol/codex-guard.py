#!/usr/bin/env python3
"""Subscription guard for one Codex scan or assessment. Runs on the host as root.

Usage: codex-guard.py scan|assessment <id> <weekly-cap-percent> <log>

Every 30 s it reads the run's status and jobs; every 5 min it refreshes the
Codex account usage (OpenKritt's own usage API call, no model). It STOPS the
run, through the API, when:
  - a job failed with a provider refusal, cyber-safety block, access-program
    or egress/auth error;
  - a job's Codex session shows a model other than the expected one, or an
    access program other than the expected one;
  - the Codex weekly (or 5-hour) usage reaches the cap.
It never prints account labels, emails or credentials. Exit 0 when the run
reaches a terminal status by itself, 3 when the guard stopped it.
"""

import json
import re
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone

API = "http://127.0.0.1:3002/api"
MODEL = "gpt-6-sol"
PROGRAM = "daybreak_blue"
BAD_ERROR = re.compile(
    r"refus|safety|cyber|access.?program|not_allowlisted|egress|proxy|unauthori[sz]ed|401|403|"
    r"invalid.?grant|token.?(expired|refresh)|login|policy",
    re.I,
)

kind, run_id, cap, log_path = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
assert kind in ("scan", "assessment")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg):
    with open(log_path, "a") as fh:
        fh.write(f"{now()} {msg}\n")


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
    return [line for line in out.stdout.splitlines() if line.strip()]


def codex_quota():
    data = get("/accounts?refresh=1")
    rows = []
    for provider in data.get("providers") or []:
        if provider.get("id") != "codex":
            continue
        for account in provider.get("accounts") or []:
            limits = account.get("rateLimits") or {}
            for window in ("primary", "secondary"):
                entry = limits.get(window)
                if entry:
                    rows.append((int(entry.get("windowMinutes") or 0), float(entry.get("usedPercent") or 0), entry.get("resetsAt")))
    return rows


def status():
    data = get(f"/{kind}s/{run_id}")
    data = data.get(kind, data)
    return data.get("status"), data.get("stage") or data.get("currentStage") or ""


if kind == "scan":
    table, key, err_status = "workflows.step_metadata", "scan_id", "status='failed'"
else:
    table, key, err_status = "workflows.assessment_jobs", "assessment_id", "status='failed'"


def stop(reason):
    log(f"STOP: {reason}")
    try:
        result = patch(f"/{kind}s/{run_id}", {"status": "stopped"})
        result = result.get(kind, result)
        log(f"{kind} status now {result.get('status')}")
    except Exception as exc:  # report, never retry around it
        log(f"stop request failed: {exc}")
    sys.exit(3)


log(f"guard start {kind}={run_id} weekly_cap={cap} model={MODEL} program={PROGRAM}")
last_quota = 0.0
while True:
    try:
        st, stage = status()
    except Exception as exc:
        log(f"status read failed: {exc}")
        time.sleep(30)
        continue
    bad = psql(
        f"select id||':'||left(regexp_replace(coalesce(error,''),'[\\r\\n]+',' ','g'),200) from {table} "
        f"where {key}={run_id} and {err_status} order by id;"
    )
    bad = [row for row in bad if BAD_ERROR.search(row.split(":", 1)[1] if ":" in row else row)]
    models = psql(
        f"select distinct jsonb_path_query(raw_token_usage, '$.codexAccess.codexSession.models[*]') #>> '{{}}' "
        f"from {table} where {key}={run_id};"
    )
    programs = psql(
        f"select distinct jsonb_path_query(raw_token_usage, '$.codexAccess.codexSession.cyberAccessPrograms[*]') #>> '{{}}' "
        f"from {table} where {key}={run_id};"
    )
    counts = psql(f"select status, count(*) from {table} where {key}={run_id} group by 1 order by 1;")
    quota_note = ""
    if time.time() - last_quota >= 300:
        try:
            quota = codex_quota()
            last_quota = time.time()
            quota_note = " quota=" + ",".join(f"{w}m:{p:g}%" for w, p, _ in quota)
            for window, used, resets in quota:
                if used >= cap:
                    stop(f"Codex usage {used:g}% of the {window}-minute window reached the cap {cap:g}% (resets {resets})")
        except Exception as exc:
            log(f"quota read failed: {exc}")
    log(f"status={st} stage={stage} jobs=[{' '.join(counts)}] models={models} programs={programs}{quota_note}")
    if bad:
        stop(f"provider/egress/access failure: {bad[:3]}")
    if any(model != MODEL for model in models):
        stop(f"unexpected model in Codex session: {models}")
    if any(program != PROGRAM for program in programs):
        stop(f"unexpected access program in Codex session: {programs}")
    if st in ("completed", "stopped", "failed"):
        log(f"{kind} terminal: {st}")
        sys.exit(0)
    time.sleep(30)
