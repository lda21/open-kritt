#!/bin/bash
# Full Mythos 5.2 portfolio run on the Claude subscription, after the GPT-6 Sol run and the Claude weekly
# reset. Each run is under claude-guard.py, which pauses at the caps in caps.env (5-hour and weekly
# windows) and resumes after the reset, so the run can span several 5-hour windows and up to MAX_WEEKS
# weekly windows.
#  0. waits until NOT_BEFORE, the Sol assessment has completed, and nothing else is running;
#  1. starts the Claude-only egress proxy (api.anthropic.com:443) if it is not running;
#  2. smoke test (mythos-smoke.sh), once;
#  3. the nine W-arms, one at a time (same arms.txt as Sol);
#  4. the portfolio assessment over Mythos EFA scan 3 plus the nine new scans, configured like assessment 1
#     except model, provider and harness, ranker v2 (id 3), 2 workers, the same npm audit import.
# Halts on a guard stop, a smoke failure or a scan that does not complete. Resumable: done arms are in
# done.txt, and the assessment is created once.
set -u
D=/var/log/okbench/mythos; API=http://127.0.0.1:3002/api; LOG=$D/supervisor.log; EFA_SCAN=3
NOT_BEFORE=${NOT_BEFORE:-2026-12-07T07:05:00Z}
touch $D/done.txt
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $LOG; }
cap() { grep "^$1=" $D/caps.env | cut -d= -f2; }
claude_usage() { curl -s "$API/accounts?refresh=1" | python3 -c '
import json,sys
from datetime import datetime
d=json.load(sys.stdin); five=week=bucket=None
for p in d.get("providers") or []:
    if p.get("id")!="claude": continue
    for a in p.get("accounts") or []:
        rl=a.get("rateLimits") or {}
        for w in ("primary","secondary"):
            e=rl.get(w) or {}
            if not e: continue
            u=float(e.get("usedPercent") or 0)
            if int(e.get("windowMinutes") or 0)<=300: five=max(five or 0,u)
            else:
                week=max(week or 0,u)
                bucket=round(datetime.fromisoformat(str(e.get("resetsAt")).replace("Z","+00:00")).timestamp()/86400)
assert five is not None and week is not None and bucket is not None
print(five, week, bucket)'; }
# wait until both windows leave room for the next run (the guard pauses mid-run at the caps); sets RF RW
wait_for_room() {
  local said=0
  while :; do
    [ -f $D/STOP ] && { log "STOP file present; exiting"; exit 0; }
    read F W B <<< "$(claude_usage)" || { log "cannot read Claude usage; retrying"; sleep 300; continue; }
    # weekly windows used by the whole Mythos portfolio (the guard limits each run separately)
    grep -qx "$B" $D/weeks.txt 2>/dev/null || echo "$B" >> $D/weeks.txt
    [ "$(wc -l < $D/weeks.txt)" -le "$(cap MAX_WEEKS | cut -d. -f1)" ] || { log "portfolio would use more than $(cap MAX_WEEKS) weekly windows; halting before $1"; exit 5; }
    if python3 -c "import sys; sys.exit(0 if $F < $(cap FIVE_HOUR_CAP) - 25 and $W < $(cap WEEKLY_CAP) - 5 else 1)"; then
      RF=$F; RW=$W; return 0; fi
    [ $said = 0 ] && log "waiting for quota room before $1: 5h=$F% weekly=$W% (caps $(cap FIVE_HOUR_CAP)/$(cap WEEKLY_CAP))"; said=1
    sleep 600
  done
}

log "mythos supervisor start not_before=$NOT_BEFORE caps=[$(tr '\n' ' ' < $D/caps.env)]"
# ---- 0. wait for the Sol run, the weekly reset and an idle engine
while :; do
  [ -f $D/STOP ] && { log "STOP file present; exiting"; exit 0; }
  NOW=$(date -u +%FT%TZ)
  SOL_AID=$(cat /var/log/okbench/sol/assessment/assessment-id.txt 2>/dev/null)
  SOL_ST=$([ -n "$SOL_AID" ] && [ -f /var/log/okbench/sol/assessment/finished-at.txt ] && curl -s $API/assessments/$SOL_AID | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("assessment",d).get("status"))')
  NACT=$(curl -s "$API/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending","paused","post_processing","prewarming_cache") for s in d))')
  AACT=$(curl -s "$API/assessments?pageSize=200" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sum(a["status"] in ("pending","running") for a in d["items"]))')
  if [[ "$NOW" > "$NOT_BEFORE" ]] && [ "$SOL_ST" = completed ] && [ "$NACT$AACT" = 00 ] && ! pgrep -f run-sol.sh >/dev/null; then break; fi
  [ -z "${WAITED:-}" ] && log "waiting: now=$NOW not_before=$NOT_BEFORE sol_assessment=${SOL_ST:-none} active=$NACT/$AACT"; WAITED=1
  sleep 300
done
log "preconditions met: Sol assessment $SOL_AID completed, weekly reset passed, engine idle"

# ---- 1. Claude-only egress proxy
cd /opt/open-kritt
if [ "$(docker inspect -f '{{.State.Running}}' open-kritt-egress-proxy-claude 2>/dev/null)" != true ]; then
  docker compose --profile egress-proxy-claude up -d --no-build --no-deps egress-proxy-claude >> $LOG 2>&1
  sleep 5
fi
[ "$(docker inspect -f '{{.State.Running}}' open-kritt-egress-proxy-claude)" = true ] \
  && [ "$(docker inspect open-kritt-egress-proxy-claude --format '{{range .Config.Env}}{{println .}}{{end}}' | grep '^EGRESS_PROXY_ALLOW=')" = "EGRESS_PROXY_ALLOW=api.anthropic.com:443" ] \
  || { log "claude egress proxy not running with the api.anthropic.com:443 allowlist; halting"; exit 4; }
log "claude egress proxy running (allow api.anthropic.com:443 only)"

# ---- 2. smoke test, once
if [ ! -f $D/smoke/SMOKE_OK ]; then
  wait_for_room smoke
  $D/mythos-smoke.sh >> $D/smoke.out 2>&1 || { log "smoke test failed; halting for review"; exit 3; }
fi

# ---- 3. arms
while :; do
  [ -f $D/STOP ] && { log "STOP file present; exiting"; exit 0; }
  LINE=$(grep -v '^#' $D/arms.txt | awk 'NF' | while read N W X; do grep -qx "$N" $D/done.txt || { echo "$N $W $X"; break; }; done)
  [ -z "$LINE" ] && break
  read NAME WF SCA <<< "$LINE"
  wait_for_room $NAME; F=$RF; W=$RW
  log "arm $NAME wf=$WF claude 5h=$F% weekly=$W%"
  SID=$($D/start-mythos-arm.sh $NAME $WF "$SCA" 2>&1 | tee -a $D/$NAME.start.log | tail -1)
  case "$SID" in ''|*[!0-9]*) log "start failed for $NAME: $SID"; exit 2;; esac
  echo "$F $W" > $D/$NAME/claude-before.txt
  python3 $D/claude-guard.py scan $SID $D/$NAME/guard.log $D/caps.env; RC=$?
  sleep 20; read FA WA B <<< "$(claude_usage)"
  ST=$(curl -s $API/scans/$SID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scan",d); print(d.get("status"), d.get("startedAt") or d.get("insertedAt"), d.get("finishedAt") or d.get("completedAt"))')
  echo "$FA $WA" > $D/$NAME/claude-after.txt; date -u +%FT%TZ > $D/$NAME/finished-at.txt
  log "arm $NAME scan=$SID guard_rc=$RC status/times=[$ST] claude_after 5h=$FA% weekly=$WA% pauses=$(cat $D/$NAME/guard.log.pauses.jsonl 2>/dev/null | wc -l)"
  echo "$NAME" >> $D/done.txt; echo "$NAME $SID" >> $D/scan-ids.txt
  [ $RC -eq 0 ] || { log "guard ended $NAME with rc=$RC; halting supervisor"; exit 3; }
  case "$ST" in completed*) ;; *) log "scan $SID for $NAME did not complete; halting for review"; exit 3;; esac
done
log "all arms done: $(awk '{print $2}' $D/scan-ids.txt | tr '\n' ' ')"

# ---- 4. assessment
OUT=$D/assessment; mkdir -p $OUT
[ -f $OUT/assessment-id.txt ] && { log "assessment already created ($(cat $OUT/assessment-id.txt)); not creating another"; exit 0; }
[ -f $D/STOP ] && { log "STOP file present; not starting the assessment"; exit 0; }
curl -s $API/settings | python3 -c 'import json,sys; d={k:v["value"] for k,v in json.load(sys.stdin)["settings"].items()}; assert d["disableScanWebTools"] is True and d["cyberSafetyRetryCount"]==0' \
  || { log "assessment: isolation settings wrong; not starting"; exit 4; }
[ "$(docker exec open-kritt-engine printenv ENGINE_SCAN_EGRESS_MODE)" = proxy ] && [ "$(docker inspect -f '{{.State.Running}}' open-kritt-egress-proxy-claude)" = true ] \
  || { log "assessment: egress isolation not in place; not starting"; exit 4; }
wait_for_room assessment; F=$RF; W=$RW; echo "$F $W" > $OUT/claude-before.txt
IDS="$EFA_SCAN,$(awk '{print $2}' $D/scan-ids.txt | paste -sd,)"
python3 - "$IDS" > $OUT/create.json <<'PY'
import json,sys,urllib.request
API="http://127.0.0.1:3002/api"
a1=json.load(urllib.request.urlopen(API+"/assessments/1")); a1=a1.get("assessment",a1); c=a1["configuration"]
ids=[int(x) for x in sys.argv[1].split(",")]
assert len(ids)==10, ids
print(json.dumps({"name":"dvna portfolio security assessment (Mythos 5.2, isolated)","scanIds":ids,
  "asvsLevel":a1["asvsLevel"],"severityRankerId":3,"jobLimit":c["jobLimit"],"stages":c["stages"],"autoStart":False,
  "model":"claude-mythos-5-2","modelProvider":"claude","harness":"claude-code","thinkingEffort":a1["thinkingEffort"],
  "deploymentContext":c["deploymentContext"]}))
PY
# same configuration as the Sol assessment apart from model, provider, harness and access program
python3 - $OUT/create.json /var/log/okbench/sol/assessment/create.json <<'PY' || { log "assessment: configuration differs from the Sol assessment; not starting"; exit 4; }
import json,sys
m=json.load(open(sys.argv[1])); s=json.load(open(sys.argv[2]))
skip={"name","scanIds","model","modelProvider","harness","codexAccessProgram"}
diff={k:(m.get(k),s.get(k)) for k in set(m)|set(s) if k not in skip and m.get(k)!=s.get(k)}
print("config diff vs Sol:", diff); sys.exit(1 if diff else 0)
PY
[ -s /var/log/okbench/sc/assessment/tool-run.json ] || { log "assessment: assessment 1's npm-audit import file is missing"; exit 2; }
cp /var/log/okbench/sc/assessment/tool-run.json $OUT/tool-run.json
PREV_AW=$(curl -s $API/settings | python3 -c 'import json,sys; print(json.load(sys.stdin)["settings"]["assessmentWorkers"]["value"])')
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' -d '{"assessmentWorkers":2}' >/dev/null
curl -s -X POST $API/assessments -H 'Content-Type: application/json' --data @$OUT/create.json > $OUT/created.json
AID=$(python3 -c 'import json; d=json.load(open("/var/log/okbench/mythos/assessment/created.json")); d=d.get("assessment",d); print(d.get("id") or "")')
case "$AID" in ''|*[!0-9]*) log "assessment create failed: $(head -c 300 $OUT/created.json)"; curl -s -X PATCH $API/settings -H 'Content-Type: application/json' -d "{\"assessmentWorkers\":$PREV_AW}" >/dev/null; exit 2;; esac
echo $AID > $OUT/assessment-id.txt; log "assessment $AID created for scans $IDS (claude 5h=$F% weekly=$W%, workers 2)"
curl -s -o $OUT/tool-run-result.json -w '%{http_code}' -X POST $API/assessments/$AID/tool-runs -H 'Content-Type: application/json' --data @$OUT/tool-run.json > $OUT/tool-run-http.txt
log "assessment $AID npm-audit import http=$(cat $OUT/tool-run-http.txt) (same file as assessment 1: $(sha256sum < $OUT/tool-run.json | cut -c1-12))"
date -u +%FT%TZ > $OUT/started-at.txt
ST=$(curl -s -X PATCH $API/assessments/$AID -H 'Content-Type: application/json' -d '{"status":"pending"}' | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"))')
log "assessment $AID started -> $ST"
python3 $D/claude-guard.py assessment $AID $OUT/guard.log $D/caps.env; RC=$?
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' -d "{\"assessmentWorkers\":$PREV_AW}" >/dev/null
sleep 20; read FA WA B <<< "$(claude_usage)"; echo "$FA $WA" > $OUT/claude-after.txt; date -u +%FT%TZ > $OUT/finished-at.txt
log "assessment $AID finished: guard_rc=$RC status=$(curl -s $API/assessments/$AID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"), (d.get("error") or "")[:200])') claude_after 5h=$FA% weekly=$WA% pauses=$(cat $OUT/guard.log.pauses.jsonl 2>/dev/null | wc -l) assessmentWorkers restored to $PREV_AW"
