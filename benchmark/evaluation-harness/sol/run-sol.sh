#!/bin/bash
# Full GPT-6 Sol + Daybreak Blue portfolio run on the Codex subscription, under the Codex quota guard:
#  1. the nine W-arms, one at a time (arms.txt: <name> <workflow-id> [sca-config.json]);
#  2. the portfolio assessment over Sol EFA scan 6 plus the nine new scans, configured like assessment 1
#     (read from the API) except model, provider, harness, access program and ranker v2, with 2 workers.
# Stops everything on a guard stop (quota cap, refusal/cyber block, egress/auth failure, unexpected model
# or access program) or a scan that does not complete. Resumable: done arms are in done.txt.
set -u
D=/var/log/okbench/sol; API=http://127.0.0.1:3002/api; LOG=$D/supervisor.log; CAP=${CAP:-35}; EFA_SCAN=6
touch $D/done.txt
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $LOG; }
codex_pct() { curl -s "$API/accounts?refresh=1" | python3 -c '
import json,sys
d=json.load(sys.stdin); v=[]
for p in d.get("providers") or []:
    if p.get("id")!="codex": continue
    for a in p.get("accounts") or []:
        for w in ("primary","secondary"):
            e=(a.get("rateLimits") or {}).get(w)
            if e: v.append(float(e.get("usedPercent") or 0))
print(max(v))'; }
log "sol supervisor start cap=$CAP%"
while :; do
  [ -f $D/STOP ] && { log "STOP file present; exiting"; exit 0; }
  LINE=$(grep -v '^#' $D/arms.txt | awk 'NF' | while read N W X; do grep -qx "$N" $D/done.txt || { echo "$N $W $X"; break; }; done)
  [ -z "$LINE" ] && break
  read NAME WF SCA <<< "$LINE"
  P=$(codex_pct) || { log "cannot read Codex usage; exiting"; exit 2; }
  python3 -c "import sys; sys.exit(0 if $P + 3 < $CAP else 1)" || { log "Codex usage $P% too close to cap $CAP% before $NAME; exiting"; exit 0; }
  log "arm $NAME wf=$WF codex=$P%"
  SID=$($D/start-sol-arm.sh $NAME $WF $SCA 2>&1 | tee -a $D/$NAME.start.log | tail -1)
  case "$SID" in ''|*[!0-9]*) log "start failed for $NAME: $SID"; exit 2;; esac
  python3 $D/codex-guard.py scan $SID $CAP $D/$NAME/guard.log; RC=$?
  sleep 20; PA=$(codex_pct)
  ST=$(curl -s $API/scans/$SID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scan",d); print(d.get("status"), d.get("startedAt") or d.get("insertedAt"), d.get("finishedAt") or d.get("completedAt"), json.dumps(d.get("reasoning"))[:120])')
  echo "$PA" > $D/$NAME/codex-after.txt; date -u +%FT%TZ > $D/$NAME/finished-at.txt
  log "arm $NAME scan=$SID guard_rc=$RC status/times=[$ST] codex_after=$PA% delta=$(python3 -c "print(round($PA-$P,1))")"
  echo "$NAME" >> $D/done.txt; echo "$NAME $SID" >> $D/scan-ids.txt
  [ $RC -eq 0 ] || { log "guard stopped $NAME (rc=$RC); halting supervisor"; exit 3; }
  case "$ST" in completed*) ;; *) log "scan $SID for $NAME did not complete; halting for review"; exit 3;; esac
done
log "all arms done: $(awk '{print $2}' $D/scan-ids.txt | tr '\n' ' ')"

# ---- assessment
OUT=$D/assessment; mkdir -p $OUT
[ -f $OUT/assessment-id.txt ] && { log "assessment already created ($(cat $OUT/assessment-id.txt)); not creating another"; exit 0; }
[ -f $D/STOP ] && { log "STOP file present; not starting the assessment"; exit 0; }
curl -s $API/settings | python3 -c 'import json,sys; d={k:v["value"] for k,v in json.load(sys.stdin)["settings"].items()}; assert d["disableScanWebTools"] is True and d["cyberSafetyRetryCount"]==0' \
  || { log "assessment: isolation settings wrong; not starting"; exit 4; }
[ "$(docker exec open-kritt-engine printenv ENGINE_SCAN_EGRESS_MODE)" = proxy ] && [ "$(docker inspect -f '{{.State.Running}}' open-kritt-egress-proxy-codex)" = true ] \
  || { log "assessment: egress isolation not in place; not starting"; exit 4; }
P=$(codex_pct) || { log "assessment: cannot read Codex usage"; exit 2; }; echo "$P" > $OUT/codex-before.txt
python3 -c "import sys; sys.exit(0 if $P + 5 < $CAP else 1)" || { log "assessment: Codex usage $P% too close to cap $CAP%; not starting"; exit 0; }
IDS="$EFA_SCAN,$(awk '{print $2}' $D/scan-ids.txt | paste -sd,)"
python3 - "$IDS" > $OUT/create.json <<'PY'
import json,sys,urllib.request
API="http://127.0.0.1:3002/api"
a1=json.load(urllib.request.urlopen(API+"/assessments/1")); a1=a1.get("assessment",a1); c=a1["configuration"]
ids=[int(x) for x in sys.argv[1].split(",")]
assert len(ids)==10, ids
print(json.dumps({"name":"dvna portfolio security assessment (GPT-6 Sol + Daybreak Blue, isolated)","scanIds":ids,
  "asvsLevel":a1["asvsLevel"],"severityRankerId":3,"jobLimit":c["jobLimit"],"stages":c["stages"],"autoStart":False,
  "model":"gpt-6-sol","modelProvider":"codex","harness":"codex","thinkingEffort":a1["thinkingEffort"],
  "codexAccessProgram":"daybreak_blue","deploymentContext":c["deploymentContext"]}))
PY
[ -s /var/log/okbench/sc/assessment/tool-run.json ] || { log "assessment: assessment 1's npm-audit import file is missing"; exit 2; }
cp /var/log/okbench/sc/assessment/tool-run.json $OUT/tool-run.json
PREV_AW=$(curl -s $API/settings | python3 -c 'import json,sys; print(json.load(sys.stdin)["settings"]["assessmentWorkers"]["value"])')
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' -d '{"assessmentWorkers":2}' >/dev/null
curl -s -X POST $API/assessments -H 'Content-Type: application/json' --data @$OUT/create.json > $OUT/created.json
AID=$(python3 -c 'import json; d=json.load(open("/var/log/okbench/sol/assessment/created.json")); d=d.get("assessment",d); print(d.get("id") or "")')
case "$AID" in ''|*[!0-9]*) log "assessment create failed: $(head -c 300 $OUT/created.json)"; curl -s -X PATCH $API/settings -H 'Content-Type: application/json' -d "{\"assessmentWorkers\":$PREV_AW}" >/dev/null; exit 2;; esac
echo $AID > $OUT/assessment-id.txt; log "assessment $AID created for scans $IDS (codex $P%, cap $CAP%, workers 2): $(head -c 400 $OUT/create.json | sed 's/"deploymentContext".*//')"
curl -s -o $OUT/tool-run-result.json -w '%{http_code}' -X POST $API/assessments/$AID/tool-runs -H 'Content-Type: application/json' --data @$OUT/tool-run.json > $OUT/tool-run-http.txt
log "assessment $AID npm-audit import http=$(cat $OUT/tool-run-http.txt) (same file as assessment 1: $(sha256sum < $OUT/tool-run.json | cut -c1-12))"
date -u +%FT%TZ > $OUT/started-at.txt
ST=$(curl -s -X PATCH $API/assessments/$AID -H 'Content-Type: application/json' -d '{"status":"pending"}' | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"))')
log "assessment $AID started -> $ST"
python3 $D/codex-guard.py assessment $AID $CAP $OUT/guard.log; RC=$?
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' -d "{\"assessmentWorkers\":$PREV_AW}" >/dev/null
sleep 20; PA=$(codex_pct); echo "$PA" > $OUT/codex-after.txt; date -u +%FT%TZ > $OUT/finished-at.txt
log "assessment $AID finished: guard_rc=$RC status=$(curl -s $API/assessments/$AID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"), (d.get("error") or "")[:200])') codex_after=$PA% delta=$(python3 -c "print(round($PA-$P,1))") assessmentWorkers restored to $PREV_AW"
