#!/bin/bash
# Usage: resume-assessment.sh <cap-usd> <assessment-id>  Resumes a stopped assessment under the key-usage guard of run-assessment.sh (setup, checks and loop copied from it).
set -u
OUT=/var/log/okbench/sc/assessment; mkdir -p $OUT; API=http://127.0.0.1:3002/api; LOG=/var/log/okbench/sc/supervisor.log
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $LOG; }
usage() { docker exec -i open-kritt-engine sh -c 'K=$(python3 -c "import json,os
p=os.getenv(\"OPEN_KRITT_PROVIDER_CREDENTIALS_PATH\",\"/credentials/providers.json\")
print((json.load(open(p)).get(\"credentials\") or {}).get(\"openrouter\",\"\").strip())"); curl -sS -m 20 -H "Authorization: Bearer $K" https://openrouter.ai/api/v1/key' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["usage"])'; }
curl -s $API/settings | python3 -c 'import json,sys; d=json.load(sys.stdin)["settings"]; assert d["disableScanWebTools"]["value"] is True and d["cyberSafetyRetryCount"]["value"]==0' \
  || { log "assessment: isolation settings wrong; not starting"; exit 4; }
[ "$(docker exec open-kritt-engine printenv ENGINE_SCAN_EGRESS_MODE)" = proxy ] && [ "$(docker inspect -f '{{.State.Running}}' open-kritt-egress-proxy)" = true ] \
  || { log "assessment: egress isolation not in place; not starting"; exit 4; }
CAP=$1; AID=$2
U=$(usage) || { log "assessment $AID: cannot read key usage; not resuming"; exit 2; }; echo "$U" > $OUT/key-usage-resume-before.txt
python3 -c "import sys; sys.exit(0 if $U + 1.0 < $CAP else 1)" || { log "assessment $AID: usage $U too close to cap $CAP; not resuming"; exit 0; }
ST=$(curl -s -X PATCH $API/assessments/$AID -H 'Content-Type: application/json' -d '{"status":"pending"}' | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"))')
log "assessment $AID resumed -> $ST (usage $U, cap $CAP)"
while :; do
  sleep 30
  S=$(curl -s $API/assessments/$AID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"), d.get("stage") or d.get("currentStage") or "")')
  UA=$(usage) || UA=$U
  echo "$(date -u +%FT%TZ) status=$S usage=$UA cap=$CAP" >> $OUT/guard.log
  case "$S" in completed*|failed*|stopped*) break;; esac
  if python3 -c "import sys; sys.exit(0 if $UA >= $CAP else 1)"; then
    curl -s -X PATCH $API/assessments/$AID -H 'Content-Type: application/json' -d '{"status":"stopped"}' > /dev/null
    log "assessment $AID stopped by guard at usage $UA (cap $CAP)"; break
  fi
done
sleep 20; UA=$(usage); echo "$UA" > $OUT/key-usage-after.txt
log "assessment $AID finished: $(curl -s $API/assessments/$AID | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"))') usage_after=$UA delta=$(python3 -c "print(round($UA-$U,4))")"
