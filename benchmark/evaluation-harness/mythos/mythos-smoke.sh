#!/bin/bash
# Minimal Mythos 5.2 smoke test on the Claude subscription. Runs on the host as root.
#  1. a 3-job scan (workflow 10) on dvna-bench under claude-guard.py, paused by the guard (PAUSE file)
#     while a step job runs and resumed, to check that completed jobs are kept and no job starts while
#     paused;
#  2. a 5-job assessment (requirements stage off) over completed scan 14 with 2 assessment workers.
# Checks: guard exit codes, scan/assessment completed, Claude-only runner egress policy, Claude proxy
# decisions, Mythos model in the usage of scan AND assessment jobs, no fallback credit, no settings drift.
# Writes smoke/SMOKE_OK only when every check passes. Never prints labels or secrets.
set -u
D=/var/log/okbench/mythos; S=$D/smoke; mkdir -p $S; chmod 700 $D $S
API=http://127.0.0.1:3002/api; LOG=$D/supervisor.log; G=$D/claude-guard.py; CAPS=$D/caps.env
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $LOG; }
fail() { log "smoke: FAIL: $*"; touch $S/sampler.stop; rm -f $D/PAUSE; exit 3; }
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
rm -f $S/SMOKE_OK $D/PAUSE

AACT=$(curl -s "$API/assessments?pageSize=200" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sum(a["status"] in ("pending","running") for a in d["items"]))')
[ "$AACT" = 0 ] || fail "active assessments ($AACT)"
[ "$(systemctl is-active openkritt-egress-guard.service)" = active ] && [ "$(iptables -S DOCKER-USER | grep -c 169.254.169.254)" -gt 0 ] || fail "host egress guard/IMDS rule missing"
for C in open-kritt-egress-proxy open-kritt-egress-proxy-codex open-kritt-egress-proxy-claude; do [ "$(docker inspect -f '{{.State.Running}}' $C)" = true ] || fail "$C not running"; done
curl -s $API/settings | python3 -c 'import json,sys; json.dump({k:v["value"] for k,v in json.load(sys.stdin)["settings"].items()},sys.stdout)' > $S/settings-before.json
quota > $S/quota-before.json; log "smoke: quota before $(cat $S/quota-before.json)"

( while [ ! -f $S/sampler.stop ]; do
    docker ps --filter label=open-kritt.egress-policy --format '{{.ID}} {{.Label "open-kritt.egress-policy"}} {{.Networks}}' 2>/dev/null | sed "s/^/$(date -u +%T) /"
    sleep 5; done > $S/runners.txt ) &
SAMPLER=$!
T0=$(date -u +%FT%TZ)

# ---- 1. smoke scan with a guard pause/resume
SID=$($D/start-mythos-arm.sh smoke-scan 10 "" 3 2>&1 | tee $S/start.log | tail -1)
case "$SID" in ''|*[!0-9]*) fail "scan start: $(tail -3 $S/start.log | tr '\n' ' ')";; esac
echo $SID > $S/scan-id; log "smoke: scan $SID created (workflow 10, job limit 3, claude-mythos-5-2)"
python3 $G scan $SID $S/guard-scan.log $CAPS &
GPID=$!
PAUSED=0
for i in $(seq 1 360); do
  sleep 5
  R=$(echo "select count(*) from workflows.step_metadata where scan_id=$SID and status='running';" | PSQL)
  if [ "$R" -ge 1 ] 2>/dev/null; then touch $D/PAUSE; PAUSED=1; log "smoke: PAUSE requested with $R step job(s) running"; break; fi
  kill -0 $GPID 2>/dev/null || break
done
if [ $PAUSED = 1 ]; then
  for i in $(seq 1 60); do sleep 5; grep -q "PAUSE: \['PAUSE file present'\]" $S/guard-scan.log && break; done
  grep -q "PAUSE: \['PAUSE file present'\]" $S/guard-scan.log || fail "guard did not pause the scan"
  for i in $(seq 1 240); do
    R=$(echo "select count(*) from workflows.step_metadata where scan_id=$SID and status='running';" | PSQL)
    [ "$R" = 0 ] && break; sleep 10
  done
  sleep 60
  echo "select id, step_id, status, run_time_ms from workflows.step_metadata where scan_id=$SID order by id;" | PSQL > $S/after-pause.txt
  NEWRUN=$(echo "select count(*) from workflows.step_metadata where scan_id=$SID and status='running';" | PSQL)
  log "smoke: while paused: scan=$(curl -s $API/scans/$SID | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("scan",d).get("status"))') jobs=[$(cut -d'|' -f3 $S/after-pause.txt | sort | uniq -c | tr '\n' ' ')] running=$NEWRUN"
  [ "$NEWRUN" = 0 ] || fail "a job ran while the scan was paused"
  rm -f $D/PAUSE
fi
wait $GPID; RC=$?
echo "select id, step_id, status, run_time_ms from workflows.step_metadata where scan_id=$SID order by id;" | PSQL > $S/after-resume.txt
SST=$(curl -s $API/scans/$SID | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("scan",d).get("status"))')
log "smoke: scan $SID guard_rc=$RC status=$SST pauses=$(cat $S/guard-scan.log.pauses.jsonl 2>/dev/null | wc -l)"
[ $RC -eq 0 ] && [ "$SST" = completed ] || fail "scan $SID: guard rc $RC, status $SST"
if [ $PAUSED = 1 ]; then
  python3 - $S/after-pause.txt $S/after-resume.txt <<'PY' | tee -a $LOG
import sys
rows=lambda p: {l.split("|")[0]: l for l in open(p) if l.strip()}
a, b = rows(sys.argv[1]), rows(sys.argv[2])
done_before = {k: v for k, v in a.items() if v.split("|")[2] == "completed"}
changed = [k for k, v in done_before.items() if b.get(k) != v]
print(f"smoke: resume check: {len(done_before)} job(s) completed before resume, {len(changed)} changed after resume {changed}")
sys.exit(1 if changed or not done_before else 0)
PY
  [ $? -eq 0 ] || fail "completed jobs changed after resume, or none completed before it"
fi

# ---- 2. smoke assessment over completed scan 14, two workers
PREV_AW=$(curl -s $API/settings | python3 -c 'import json,sys; print(json.load(sys.stdin)["settings"]["assessmentWorkers"]["value"])')
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' -d '{"assessmentWorkers":2}' >/dev/null
python3 - > $S/assessment.json <<'PY'
import json
print(json.dumps({"name":"SMOKE claude-mythos-5-2 (not a benchmark run)","scanIds":[14],"asvsLevel":2,
  "severityRankerId":3,"jobLimit":5,"autoStart":False,"model":"claude-mythos-5-2","modelProvider":"claude","harness":"claude-code",
  "thinkingEffort":"high","stages":{"dedupe":True,"validation":True,"ranking":True,"requirements":False},
  "deploymentContext":"Web application deployed as a container behind a network-reachable HTTP port; no deployment-specific compensating controls are known."}))
PY
curl -s -X POST $API/assessments -H 'Content-Type: application/json' --data @$S/assessment.json > $S/assessment-created.json
AID=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("assessment",d); print(d.get("id") or "")' $S/assessment-created.json)
case "$AID" in ''|*[!0-9]*) curl -s -X PATCH $API/settings -H 'Content-Type: application/json' -d "{\"assessmentWorkers\":$PREV_AW}" >/dev/null; fail "assessment create: $(head -c 300 $S/assessment-created.json)";; esac
echo $AID > $S/assessment-id
curl -s -X PATCH $API/assessments/$AID -H 'Content-Type: application/json' -d '{"status":"pending"}' >/dev/null
log "smoke: assessment $AID started"
python3 $G assessment $AID $S/guard-assessment.log $CAPS; GRC=$?
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' -d "{\"assessmentWorkers\":$PREV_AW}" >/dev/null
echo "select id, stage, kind, status, attempts, rate_limit_deferrals, model, harness, run_time_ms, left(regexp_replace(coalesce(error,''),'[\r\n]+',' ','g'),300) from workflows.assessment_jobs where assessment_id=$AID order by id;" | PSQL > $S/assessment-jobs.txt
AMOD=$(echo "select count(*) from workflows.assessment_jobs where assessment_id=$AID and raw_token_usage->'modelUsage' ? 'claude-mythos-5-2';" | PSQL)
AST=$(curl -s $API/assessments/$AID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"), (d.get("error") or "")[:200])')
log "smoke: assessment $AID guard_rc=$GRC status=[$AST] jobs_with_mythos_usage=$AMOD"
[ $GRC -eq 0 ] && [ "${AST%% *}" = completed ] || fail "assessment $AID: guard rc $GRC, status $AST"
[ "$AMOD" -ge 1 ] 2>/dev/null || fail "assessment jobs carry no Claude model usage, so the guard's model check would be blind"

# ---- egress, model and quota evidence
touch $S/sampler.stop; wait $SAMPLER 2>/dev/null
for P in claude codex default; do
  C=open-kritt-egress-proxy-$P; [ $P = default ] && C=open-kritt-egress-proxy
  docker logs --since $T0 $C 2>&1 | python3 -c '
import json,sys,collections
c=collections.Counter()
for l in sys.stdin:
    try: e=json.loads(l)
    except Exception: continue
    if e.get("event")=="egress_connection": c[(e.get("decision"),e.get("host"),e.get("port"),e.get("reason"))]+=1
for k,v in sorted(c.items()): print(v,*k)' > $S/$P-proxy-decisions.txt
done
awk '{print $3}' $S/runners.txt | sort | uniq -c > $S/runner-policies.txt
log "smoke: claude proxy [$(tr '\n' ';' < $S/claude-proxy-decisions.txt)] codex proxy [$(tr '\n' ';' < $S/codex-proxy-decisions.txt)] default proxy [$(tr '\n' ';' < $S/default-proxy-decisions.txt)] runner policies [$(tr '\n' ';' < $S/runner-policies.txt)]"
[ -s $S/runner-policies.txt ] && ! awk '{print $2}' $S/runner-policies.txt | grep -qvx claude || fail "a runner had a policy other than claude, or none was sampled"
[ ! -s $S/codex-proxy-decisions.txt ] && [ ! -s $S/default-proxy-decisions.txt ] || fail "Claude runners used another provider's proxy"
grep -q ' allow api.anthropic.com 443 ' $S/claude-proxy-decisions.txt || fail "no allowed connection to api.anthropic.com in the Claude proxy log"
! grep ' allow ' $S/claude-proxy-decisions.txt | grep -qv ' allow api.anthropic.com 443 ' || fail "the Claude proxy allowed a host other than api.anthropic.com"
sleep 30; quota > $S/quota-after.json; log "smoke: quota after $(cat $S/quota-after.json)"
curl -s $API/settings | python3 -c 'import json,sys; json.dump({k:v["value"] for k,v in json.load(sys.stdin)["settings"].items()},sys.stdout)' > $S/settings-after.json
DRIFT=$(python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); b=json.load(open(sys.argv[2])); print({k:(a[k],b.get(k)) for k in a if a[k]!=b.get(k)})' $S/settings-before.json $S/settings-after.json)
log "smoke: settings drift: $DRIFT"
[ "$DRIFT" = "{}" ] || fail "settings drift"
date -u +%FT%TZ > $S/SMOKE_OK
log "smoke: OK"
