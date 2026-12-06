#!/bin/bash
# Usage: run-assessment.sh <cap-usd> <scan-id>...  Creates and runs the portfolio security assessment under a key-usage guard.
set -u
OUT=/var/log/okbench/sc/assessment; mkdir -p $OUT; API=http://127.0.0.1:3002/api; LOG=/var/log/okbench/sc/supervisor.log
CAP=$1; shift; IDS=$(IFS=,; echo "$*")
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $LOG; }
usage() { docker exec -i open-kritt-engine sh -c 'K=$(python3 -c "import json,os
p=os.getenv(\"OPEN_KRITT_PROVIDER_CREDENTIALS_PATH\",\"/credentials/providers.json\")
print((json.load(open(p)).get(\"credentials\") or {}).get(\"openrouter\",\"\").strip())"); curl -sS -m 20 -H "Authorization: Bearer $K" https://openrouter.ai/api/v1/key' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["usage"])'; }
curl -s $API/settings | python3 -c 'import json,sys; d=json.load(sys.stdin)["settings"]; assert d["disableScanWebTools"]["value"] is True and d["cyberSafetyRetryCount"]["value"]==0' \
  || { log "assessment: isolation settings wrong; not starting"; exit 4; }
[ "$(docker exec open-kritt-engine printenv ENGINE_SCAN_EGRESS_MODE)" = proxy ] && [ "$(docker inspect -f '{{.State.Running}}' open-kritt-egress-proxy)" = true ] \
  || { log "assessment: egress isolation not in place; not starting"; exit 4; }
U=$(usage) || { log "assessment: cannot read key usage"; exit 2; }; echo "$U" > $OUT/key-usage-before.txt
python3 -c "import sys; sys.exit(0 if $U + 1.0 < $CAP else 1)" || { log "assessment: usage $U too close to cap $CAP; not starting"; exit 0; }
python3 - "$IDS" > $OUT/create.json <<'PY'
import json,sys
ids=[int(x) for x in sys.argv[1].split(",")]
print(json.dumps({"name":"dvna portfolio security assessment (GLM 5.3, isolated)","scanIds":ids,"asvsLevel":2,
  "severityRankerId":2,"jobLimit":260,"autoStart":False,"model":"z-ai/glm-5.3","modelProvider":"openrouter",
  "harness":"claude-code","thinkingEffort":"high",
  "deploymentContext":"Web application deployed as a container behind a network-reachable HTTP port; no deployment-specific compensating controls are known."}))
PY
curl -s -X POST $API/assessments -H 'Content-Type: application/json' --data @$OUT/create.json > $OUT/created.json
AID=$(python3 -c 'import json; d=json.load(open("/var/log/okbench/sc/assessment/created.json")); d=d.get("assessment",d); print(d.get("id") or "")')
case "$AID" in ''|*[!0-9]*) log "assessment create failed: $(head -c 300 $OUT/created.json)"; exit 2;; esac
echo $AID > $OUT/assessment-id.txt; log "assessment $AID created for scans $IDS (usage $U, cap $CAP)"
python3 - > $OUT/tool-run.json <<'PY'
import json
content=json.load(open("/var/log/okbench/sc/npm-audit.json"))
print(json.dumps({"toolName":"npm audit","toolVersion":"10.9","format":"npm-audit","category":"sca",
  "target":"dvna package.json resolved with npm install --package-lock-only on 2026-12-05 (lockfile not in repository)","content":content}))
PY
curl -s -o $OUT/tool-run-result.json -w '%{http_code}' -X POST $API/assessments/$AID/tool-runs -H 'Content-Type: application/json' --data @$OUT/tool-run.json > $OUT/tool-run-http.txt
log "assessment $AID npm-audit import http=$(cat $OUT/tool-run-http.txt)"
ST=$(curl -s -X PATCH $API/assessments/$AID -H 'Content-Type: application/json' -d '{"status":"pending"}' | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"))')
log "assessment $AID started -> $ST"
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
