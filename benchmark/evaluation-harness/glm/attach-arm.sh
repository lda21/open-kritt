#!/bin/bash
# Re-attaches the budget guard to an already running arm with a new cap, records it as done, then continues the supervisor.
# Usage: attach-arm.sh <arm-name> <scan-id> <cap-usd>
set -u
OUT=/var/log/okbench/sc; API=http://127.0.0.1:3002/api; LOG=$OUT/supervisor.log
NAME=$1; SID=$2; CAP=$3
usage() { docker exec -i open-kritt-engine sh -c 'K=$(python3 -c "import json,os
p=os.getenv(\"OPEN_KRITT_PROVIDER_CREDENTIALS_PATH\",\"/credentials/providers.json\")
print((json.load(open(p)).get(\"credentials\") or {}).get(\"openrouter\",\"\").strip())"); curl -sS -m 20 -H "Authorization: Bearer $K" https://openrouter.ai/api/v1/key' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["usage"])'; }
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $LOG; }
U=$(cat $OUT/$NAME/key-usage-before.txt)
log "re-attach guard: arm $NAME scan=$SID cap=$CAP (usage before arm $U)"
/var/log/okbench/glm/glm-guard.sh $SID $CAP z-ai/glm-5.3 > /dev/null 2>&1; RC=$?
sleep 20; UA=$(usage)
ST=$(curl -s $API/scans/$SID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scan",d); print(d.get("status"), d.get("startedAt") or d.get("insertedAt"), d.get("finishedAt") or d.get("completedAt"))')
echo "$UA" > $OUT/$NAME/key-usage-after.txt; date -u +%FT%TZ > $OUT/$NAME/finished-at.txt
log "arm $NAME scan=$SID guard_rc=$RC status/times=[$ST] usage_after=$UA delta=$(python3 -c "print(round($UA-$U,4))")"
echo "$NAME" >> $OUT/done.txt
[ $RC -eq 0 ] || { log "guard stopped $NAME (rc=$RC); halting supervisor"; exit 3; }
exec /var/log/okbench/sc/run-sc-arms.sh
