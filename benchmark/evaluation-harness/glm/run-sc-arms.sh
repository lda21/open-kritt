#!/bin/bash
# Runs evaluation arms sequentially under the budget guard. Reads arms from arms.txt on every iteration,
# lines: <name> <workflow-id> <arm-budget-usd> [sca-config.json]. Done arms are recorded in done.txt.
# Stops everything on a guard stop (budget, provider refusal, privacy/routing failure, unexpected model).
set -u
OUT=/var/log/okbench/sc; GLOBAL_CAP=${GLOBAL_CAP:-37}; [ -s $OUT/global-cap.txt ] && GLOBAL_CAP=$(python3 -c "print(min($GLOBAL_CAP, float(open(\"$OUT/global-cap.txt\").read())))"); LOG=$OUT/supervisor.log
API=http://127.0.0.1:3002/api
touch $OUT/done.txt
usage() { docker exec -i open-kritt-engine sh -c 'K=$(python3 -c "import json,os
p=os.getenv(\"OPEN_KRITT_PROVIDER_CREDENTIALS_PATH\",\"/credentials/providers.json\")
print((json.load(open(p)).get(\"credentials\") or {}).get(\"openrouter\",\"\").strip())"); curl -sS -m 20 -H "Authorization: Bearer $K" https://openrouter.ai/api/v1/key' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["usage"])'; }
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $LOG; }
log "supervisor start global_cap=$GLOBAL_CAP"
while :; do
  [ -f $OUT/STOP ] && { log "STOP file present; exiting"; exit 0; }
  LINE=$(grep -v '^#' $OUT/arms.txt | awk 'NF' | while read N W B X; do grep -qx "$N" $OUT/done.txt || { echo "$N $W $B $X"; break; }; done)
  [ -z "$LINE" ] && { log "all arms done"; exit 0; }
  read NAME WF BUD SCA <<< "$LINE"
  U=$(usage) || { log "cannot read key usage; exiting"; exit 2; }
  CAP=$(python3 -c "print(round(min($U+$BUD, $GLOBAL_CAP),4))")
  if python3 -c "import sys; sys.exit(0 if $U + 0.75 > $GLOBAL_CAP else 1)"; then log "budget exhausted before $NAME (usage $U); exiting"; exit 0; fi
  log "arm $NAME wf=$WF usage=$U cap=$CAP"
  SID=$(/var/log/okbench/sc/start-sc-arm.sh $NAME $WF $CAP $SCA 2>&1 | tee -a $OUT/$NAME.start.log | tail -1)
  case "$SID" in ''|*[!0-9]*) log "start failed for $NAME: $SID"; exit 2;; esac
  /var/log/okbench/glm/glm-guard.sh $SID $CAP z-ai/glm-5.3 > /dev/null 2>&1; RC=$?
  sleep 20; UA=$(usage)
  ST=$(curl -s $API/scans/$SID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scan",d); print(d.get("status"), d.get("startedAt") or d.get("insertedAt"), d.get("finishedAt") or d.get("completedAt"))')
  echo "$UA" > $OUT/$NAME/key-usage-after.txt; date -u +%FT%TZ > $OUT/$NAME/finished-at.txt
  log "arm $NAME scan=$SID guard_rc=$RC status/times=[$ST] usage_after=$UA delta=$(python3 -c "print(round($UA-$U,4))")"
  echo "$NAME" >> $OUT/done.txt
  [ $RC -eq 0 ] || { log "guard stopped $NAME (rc=$RC); halting supervisor"; exit 3; }
done
