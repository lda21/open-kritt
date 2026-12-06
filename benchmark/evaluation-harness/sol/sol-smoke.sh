#!/bin/bash
# Minimal GPT-6 Sol + Daybreak Blue smoke test on the Codex subscription. Runs on the host as root.
#  1. a 2-job scan (workflow 10, job limit 2) on dvna-bench;
#  2. a 5-job assessment (requirements stage off) over completed scan 14, run with 2 assessment workers,
#     stopped while a model job runs and resumed, to check that completed jobs are kept.
# Records Codex quota before/after (percentages only), runner egress-policy labels, the Codex proxy's
# decisions, and the Codex session model/access program of every job. Never prints labels or secrets.
set -u
D=/var/log/okbench/sol; S=$D/smoke; mkdir -p $S; chmod 700 $D $S
API=http://127.0.0.1:3002/api; LOG=$D/supervisor.log; G=$D/codex-guard.py
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $LOG; }
PSQL() { docker exec -i open-kritt-db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -At -F"|"' ; }
quota() { curl -s "$API/accounts?refresh=1" | python3 -c '
import json,sys
d=json.load(sys.stdin); out={}
for p in d.get("providers") or []:
    for i,a in enumerate(p.get("accounts") or []):
        rl=a.get("rateLimits") or {}
        out[p["id"]+"#"+str(i)]={w:{k:(rl.get(w) or {}).get(k) for k in ("usedPercent","windowMinutes","resetsAt")} for w in ("primary","secondary") if rl.get(w)}
print(json.dumps(out))'; }
cd /opt/open-kritt

# ---- preconditions (fail closed)
NACT=$(curl -s "$API/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending","paused","post_processing","prewarming_cache") for s in d))')
AACT=$(curl -s "$API/assessments?pageSize=200" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sum(a["status"] in ("pending","running") for a in d["items"]))')
[ "$NACT$AACT" = 00 ] || { log "smoke: active scans/assessments ($NACT/$AACT); not starting"; exit 1; }
grep -qx 'ENGINE_SCAN_EGRESS_MODE=proxy' .env && grep -qx 'ENGINE_SCAN_EGRESS_ALLOW=openrouter.ai:443' .env && grep -qx 'ENGINE_SCAN_EGRESS_ALLOW_CODEX=chatgpt.com:443' .env \
  || { log "smoke: egress configuration changed; not starting"; exit 1; }
docker exec open-kritt-engine python3 -c '
from open_kritt_engine.scan_isolation import read_scan_egress_settings as r, scan_web_tools_disabled as w
s=r(); assert s.mode=="proxy" and s.error is None and dict(s.provider_proxies).get("codex")=="open-kritt-egress-proxy-codex", s
assert w(data_dir="/data") is True' || { log "smoke: engine egress/web-tool settings wrong; not starting"; exit 1; }
for C in open-kritt-egress-proxy open-kritt-egress-proxy-codex; do [ "$(docker inspect -f '{{.State.Running}}' $C)" = true ] || { log "smoke: $C not running"; exit 1; }; done
[ "$(docker inspect open-kritt-egress-proxy-codex --format '{{range .Config.Env}}{{println .}}{{end}}' | grep '^EGRESS_PROXY_ALLOW=')" = "EGRESS_PROXY_ALLOW=chatgpt.com:443" ] || { log "smoke: codex proxy allowlist is not chatgpt.com:443 only"; exit 1; }
curl -s $API/settings | python3 -c 'import json,sys; d={k:v["value"] for k,v in json.load(sys.stdin)["settings"].items()}; assert d["disableScanWebTools"] is True and d["cyberSafetyRetryCount"]==0, d' \
  || { log "smoke: isolation/retry settings wrong; not starting"; exit 1; }
[ "$(systemctl is-active openkritt-egress-guard.service)" = active ] && [ "$(iptables -S DOCKER-USER | grep -c 169.254.169.254)" -gt 0 ] || { log "smoke: host egress guard/IMDS rule missing"; exit 1; }
curl -s $API/severity-rankers | python3 -c '
import json,sys,hashlib
d=json.load(sys.stdin); d=d.get("items",d.get("severityRankers",d)) if isinstance(d,dict) else d
r=[x for x in d if str(x["id"])=="3"][0]; assert r["mode"]=="neutral" and hashlib.sha256(r["content"].encode()).hexdigest().startswith("2332c570cd2712ad"), "ranker 3 mismatch"' \
  || { log "smoke: ranker 3 missing or changed"; exit 1; }
( cd local_repos/dvna-bench && find . -type f -not -path './.git/*' -print0 | sort -z | xargs -0 sha256sum ) > $S/dvna-manifest.txt
cmp -s /var/log/okbench/glm53/dvna-manifest.txt $S/dvna-manifest.txt || { log "smoke: dvna-bench differs from the frozen input"; exit 1; }
curl -s $API/settings | python3 -c 'import json,sys; json.dump({k:v["value"] for k,v in json.load(sys.stdin)["settings"].items()},sys.stdout)' > $S/settings-before.json
quota > $S/quota-before.json; log "smoke: preconditions ok; quota before $(cat $S/quota-before.json)"

# ---- runner sampler: egress-policy labels and networks of live sandbox containers
( while [ ! -f $S/sampler.stop ]; do
    docker ps --filter label=open-kritt.egress-policy --format '{{.ID}} {{.Label "open-kritt.egress-policy"}} {{.Networks}}' 2>/dev/null | sed "s/^/$(date -u +%T) /"
    sleep 5; done > $S/runners.txt ) &
SAMPLER=$!
T0=$(date -u +%FT%TZ)

# ---- 1. smoke scan
python3 - > $S/scan.json <<'PY'
import json, urllib.request
API="http://127.0.0.1:3002/api"
s3=json.load(urllib.request.urlopen(API+"/scans/3")); s3=s3.get("scan",s3)
rk=json.load(urllib.request.urlopen(API+"/severity-rankers")); rk=rk.get("items",rk.get("severityRankers",rk)) if isinstance(rk,dict) else rk
ranker=[r for r in rk if str(r["id"])=="3"][0]
cfg=s3["configuration"]
print(json.dumps({"workflowId":10,"postScriptId":s3["postScriptId"],"agentSkillIds":[],"launchPolicy":"queue",
 "repo_kind":s3["repoKind"],"repo_full":s3["repoFull"],"repo_scope":s3["repoScope"],"dependencies":[],
 "configuration":{"repeat_runs":1,"post_script_ids":cfg["post_script_ids"]},
 "model":"gpt-6-sol","model_provider":"codex","harness":"codex","thinking_effort":"high","codex_access_program":"daybreak_blue",
 "post_processing_thinking_effort":cfg.get("post_processing_thinking_effort","high"),
 "severity_ranker":ranker["content"],"severity_ranker_mode":"neutral","jobLimit":2,"extra":{}}))
PY
curl -s -X POST $API/scans -H 'Content-Type: application/json' --data @$S/scan.json > $S/scan-created.json
SID=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("scan",d); print(d.get("id") or "")' $S/scan-created.json)
case "$SID" in ''|*[!0-9]*) log "smoke: scan create failed: $(head -c 400 $S/scan-created.json)"; touch $S/sampler.stop; exit 2;; esac
echo $SID > $S/scan-id; log "smoke: scan $SID created (workflow 10, job limit 2, gpt-6-sol daybreak_blue)"
python3 $G scan $SID 15 $S/guard-scan.log; RC=$?
echo "select id, step_id, status, model, harness, run_time_ms, raw_token_usage->'codexAccess', left(regexp_replace(coalesce(error,''),'[\r\n]+',' ','g'),300) from workflows.step_metadata where scan_id=$SID order by id;" | PSQL > $S/scan-jobs.txt
SST=$(curl -s $API/scans/$SID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scan",d); print(d.get("status"), json.dumps(d.get("reasoning"))[:200])')
log "smoke: scan $SID guard_rc=$RC status=[$SST]"
cat $S/scan-jobs.txt
[ $RC -eq 0 ] || { log "smoke: guard stopped the scan; not continuing"; touch $S/sampler.stop; exit 3; }

# ---- 2. smoke assessment over completed scan 14, two workers, stop/resume check
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' -d '{"assessmentWorkers":2}' >/dev/null
sleep 5
python3 - > $S/assessment.json <<'PY'
import json
print(json.dumps({"name":"SMOKE gpt-6-sol daybreak_blue (not a benchmark run)","scanIds":[14],"asvsLevel":2,
  "severityRankerId":3,"jobLimit":5,"autoStart":False,"model":"gpt-6-sol","modelProvider":"codex","harness":"codex",
  "thinkingEffort":"high","codexAccessProgram":"daybreak_blue",
  "stages":{"dedupe":True,"validation":True,"ranking":True,"requirements":False},
  "deploymentContext":"Web application deployed as a container behind a network-reachable HTTP port; no deployment-specific compensating controls are known."}))
PY
curl -s -X POST $API/assessments -H 'Content-Type: application/json' --data @$S/assessment.json > $S/assessment-created.json
AID=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("assessment",d); print(d.get("id") or "")' $S/assessment-created.json)
case "$AID" in ''|*[!0-9]*) log "smoke: assessment create failed: $(head -c 400 $S/assessment-created.json)"; touch $S/sampler.stop; exit 2;; esac
echo $AID > $S/assessment-id
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("assessment",d); c=d.get("configuration") or {}; print("created", d.get("id"), d.get("status"), d.get("model"), c.get("codexAccessProgram"), c.get("severityRankerId"), c.get("jobLimit"), c.get("stages"))' $S/assessment-created.json | tee -a $LOG
curl -s -X PATCH $API/assessments/$AID -H 'Content-Type: application/json' -d '{"status":"pending"}' >/dev/null
log "smoke: assessment $AID started"
python3 $G assessment $AID 15 $S/guard-assessment.log &
GPID=$!
# stop while the first model job runs, wait for it to finish, check nothing new starts, then resume
STOPPED=0
for i in $(seq 1 240); do
  sleep 5
  R=$(echo "select count(*) from workflows.assessment_jobs where assessment_id=$AID and kind='model' and status='running';" | PSQL)
  if [ "$R" -ge 1 ] 2>/dev/null; then
    echo "select id, stage, status, attempts, started_at from workflows.assessment_jobs where assessment_id=$AID and kind='model' order by id;" | PSQL > $S/at-stop.txt
    curl -s -X PATCH $API/assessments/$AID -H 'Content-Type: application/json' -d '{"status":"stopped"}' >/dev/null
    log "smoke: assessment $AID stopped with $R model job(s) running"; STOPPED=1; break
  fi
  ST=$(curl -s $API/assessments/$AID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"))')
  case "$ST" in completed|failed|stopped) break;; esac
done
wait $GPID; GRC=$?
if [ $STOPPED = 1 ]; then
  for i in $(seq 1 180); do
    R=$(echo "select count(*) from workflows.assessment_jobs where assessment_id=$AID and kind='model' and status='running';" | PSQL)
    [ "$R" = 0 ] && break; sleep 10
  done
  sleep 60
  echo "select id, stage, status, attempts, started_at, finished_at from workflows.assessment_jobs where assessment_id=$AID and kind='model' order by id;" | PSQL > $S/after-stop.txt
  log "smoke: while stopped: $(echo "select status||'='||count(*) from workflows.assessment_jobs where assessment_id=$AID and kind='model' group by status;" | PSQL | tr '\n' ' ')"
  curl -s -X PATCH $API/assessments/$AID -H 'Content-Type: application/json' -d '{"status":"pending"}' >/dev/null
  log "smoke: assessment $AID resumed"
  python3 $G assessment $AID 15 $S/guard-assessment.log; GRC=$?
  echo "select id, stage, status, attempts, started_at, finished_at from workflows.assessment_jobs where assessment_id=$AID and kind='model' order by id;" | PSQL > $S/after-resume.txt
  python3 - $S/after-stop.txt $S/after-resume.txt <<'PY' | tee -a /var/log/okbench/sol/supervisor.log
import sys
rows=lambda p: {l.split("|")[0]: l for l in open(p) if l.strip()}
a, b = rows(sys.argv[1]), rows(sys.argv[2])
done_before = {k: v for k, v in a.items() if v.split("|")[2] == "completed"}
changed = [k for k, v in done_before.items() if b.get(k) != v]
print(f"resume check: {len(done_before)} job(s) completed before resume, {len(changed)} changed after resume {changed}")
PY
fi
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' -d '{"assessmentWorkers":1}' >/dev/null
echo "select id, stage, kind, status, attempts, rate_limit_deferrals, model, harness, run_time_ms, started_at, finished_at, raw_token_usage->'codexAccess', left(regexp_replace(coalesce(error,''),'[\r\n]+',' ','g'),300) from workflows.assessment_jobs where assessment_id=$AID order by id;" | PSQL > $S/assessment-jobs.txt
echo "select event, payload->>'access_program', payload->>'model', payload->>'harness', count(*) from workflows.job_audit_events where assessment_id=$AID group by 1,2,3,4 order by 1;" | PSQL > $S/assessment-audit.txt
echo "select event, count(*) from workflows.job_audit_events where scan_id=$SID group by 1 order by 1;" | PSQL > $S/scan-audit.txt
AST=$(curl -s $API/assessments/$AID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"), d.get("stage") or "", (d.get("error") or "")[:200])')
log "smoke: assessment $AID guard_rc=$GRC status=[$AST]"

# ---- egress and quota evidence
touch $S/sampler.stop; wait $SAMPLER 2>/dev/null
docker logs --since $T0 open-kritt-egress-proxy-codex 2>&1 | python3 -c '
import json,sys,collections
c=collections.Counter()
for l in sys.stdin:
    try: e=json.loads(l)
    except Exception: continue
    if e.get("event")=="egress_connection": c[(e.get("decision"),e.get("host"),e.get("port"),e.get("reason"))]+=1
for k,v in sorted(c.items()): print(v,*k)' > $S/codex-proxy-decisions.txt
docker logs --since $T0 open-kritt-egress-proxy 2>&1 | python3 -c '
import json,sys,collections
c=collections.Counter()
for l in sys.stdin:
    try: e=json.loads(l)
    except Exception: continue
    if e.get("event")=="egress_connection": c[(e.get("decision"),e.get("host"),e.get("port"),e.get("reason"))]+=1
for k,v in sorted(c.items()): print(v,*k)' > $S/default-proxy-decisions.txt
awk '{print $3}' $S/runners.txt | sort | uniq -c > $S/runner-policies.txt
sleep 30; quota > $S/quota-after.json
log "smoke: codex proxy [$(tr '\n' ';' < $S/codex-proxy-decisions.txt)] default proxy [$(tr '\n' ';' < $S/default-proxy-decisions.txt)] runner policies [$(tr '\n' ';' < $S/runner-policies.txt)]"
log "smoke: quota after $(cat $S/quota-after.json)"
curl -s $API/settings | python3 -c 'import json,sys; json.dump({k:v["value"] for k,v in json.load(sys.stdin)["settings"].items()},sys.stdout)' > $S/settings-after.json
python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); b=json.load(open(sys.argv[2])); print("settings drift:", {k:(a[k],b.get(k)) for k in a if a[k]!=b.get(k)})' $S/settings-before.json $S/settings-after.json | tee -a $LOG
echo SMOKE_DONE
