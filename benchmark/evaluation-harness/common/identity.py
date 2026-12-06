#!/usr/bin/env python3
"""Model-identity report for benchmark scans (read-only).

Claude: per-job `modelUsage` stored by OpenKritt (keys = models that actually answered).
Codex:  archived Codex session files: the model in each turn_context and any reroute event,
        plus the per-job `codexAccess` record (requested program; model and program from the
        Codex session turn_context) when the scan requested a cyber access program.
Usage: identity.py <scan_id> [<scan_id> ...]
"""
import collections, glob, json, os, subprocess, sys

ROLL = "/var/log/okbench/codex-rollouts"
SQL = """select coalesce(json_agg(t),'[]') from (
 select m.id, m.status, m.kind, s.model_provider, s.model,
        m.raw_token_usage->'modelUsage' as mu,
        m.raw_token_usage->'codexAccess' as ca,
        s.configuration->>'codex_access_program' as program
 from workflows.step_metadata m join public.scans s on s.id = m.scan_id
 where m.scan_id = {scan} and m.run_started_at is not null
   and coalesce(m.status,'') not in ('running','queued','pending')) t;"""


def psql(query):
    p = subprocess.run(
        ["docker", "exec", "-i", "open-kritt-db", "sh", "-c",
         'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -At'],
        input=query, capture_output=True, text=True, check=True)
    return json.loads(p.stdout.strip() or "[]")


def codex_identity(job_id):
    models, reroutes = collections.Counter(), []
    for path in glob.glob(f"{ROLL}/metadata-{job_id}/*.jsonl"):
        for line in open(path, errors="ignore"):
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            pl = e.get("payload") if isinstance(e.get("payload"), dict) else {}
            if e.get("type") == "turn_context" and pl.get("model"):
                models[pl["model"]] += 1
            kind = str(pl.get("type") or e.get("type") or "")
            if "reroute" in kind.lower():
                reroutes.append({k: pl.get(k) for k in pl if k != "type"})
    return models, reroutes


def report(scan):
    jobs = psql(SQL.format(scan=int(scan)))
    if not jobs:
        print(f"scan {scan}: no finished jobs yet")
        return
    provider, requested = jobs[0]["model_provider"], jobs[0]["model"]
    served, unverified, mismatched, rerouted = collections.Counter(), [], [], []
    program = jobs[0].get("program")
    programs, program_bad, program_unverified = collections.Counter(), [], []
    unverified_kinds = collections.Counter()
    for j in jobs:
        if provider == "claude":
            mu = j["mu"] or {}
            if not mu:
                unverified.append(j["id"])
            for model in mu:
                served[model] += 1
            if mu and requested not in mu:
                mismatched.append((j["id"], list(mu)))
        else:
            models, reroutes = codex_identity(j["id"])
            ca = j.get("ca") or {}
            sess = ca.get("codexSession") or {}
            if sess.get("source") == "codex_session_turn_context":
                for m in sess.get("models") or []:
                    models.setdefault(m, 0)
                for p in sess.get("cyberAccessPrograms") or []:
                    programs[p] += 1
                if program and list(sess.get("cyberAccessPrograms") or []) != [program]:
                    program_bad.append((j["id"], sess.get("cyberAccessPrograms")))
            elif program:
                program_unverified.append((j["id"], j.get("kind"), sess.get("source") or "missing"))
            if program and ca.get("requestedCyberAccessProgram") != program:
                program_bad.append((j["id"], "requested=" + str(ca.get("requestedCyberAccessProgram"))))
            if not models:
                unverified.append(j["id"])
                unverified_kinds[str(j.get("kind"))] += 1
            served.update(models.keys())
            if models and set(models) != {requested}:
                mismatched.append((j["id"], dict(models)))
            if reroutes:
                rerouted.append((j["id"], reroutes))
    print(json.dumps({
        "scan": int(scan), "provider": provider, "requested": requested, "jobs_finished": len(jobs),
        "jobs_by_served_model": dict(served),
        "jobs_without_identity_evidence": len(unverified),
        "jobs_without_identity_evidence_by_kind": dict(unverified_kinds), "unverified_job_ids": unverified[:50],
        "jobs_not_served_by_requested_model": mismatched[:50], "reroute_events": rerouted[:50],
        "requested_access_program": program,
        "jobs_by_session_access_program": dict(programs),
        "jobs_with_wrong_access_program": program_bad[:50],
        "jobs_without_session_access_evidence": len(program_unverified),
        "jobs_without_session_access_evidence_sample": program_unverified[:20],
        "verdict": "OK" if not mismatched and not rerouted and not unverified and not program_bad else "CHECK",
    }, indent=1))


if __name__ == "__main__":
    for scan_id in sys.argv[1:]:
        report(scan_id)
