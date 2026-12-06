#!/bin/bash
# Budget and refusal guard for one GLM scan. Runs on the host as root.
# Usage: glm-guard.sh <scan_id> <usage_cap_usd> <expected_model>
# Every 30 s it reads the OpenRouter key usage (the key never leaves the engine
# container and is never printed) and the scan's jobs. It STOPS the scan when:
#  - key usage >= cap (budget exhaustion), or
#  - any job failed with a provider refusal, privacy/routing mismatch, or 402/credit error, or
#  - any job reports a model other than the expected GLM model in its modelUsage.
set -u
SCAN=$1; CAP=$2; MODEL=$3
API=http://127.0.0.1:3002/api
LOG=/var/log/okbench/glm/guard-scan$SCAN.log
PSQL() { docker exec -i open-kritt-db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -At -F"|"' ; }
usage() {
  docker exec -i open-kritt-engine sh -c 'K=$(python3 -c "import json,os
p=os.getenv(\"OPEN_KRITT_PROVIDER_CREDENTIALS_PATH\",\"/credentials/providers.json\")
print((json.load(open(p)).get(\"credentials\") or {}).get(\"openrouter\",\"\").strip())"); curl -sS -m 20 -H "Authorization: Bearer $K" https://openrouter.ai/api/v1/key' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d.get("usage"), d.get("limit"), d.get("limit_remaining"))'
}
stop_scan() {
  echo "$(date -u +%FT%TZ) STOP: $*" | tee -a $LOG
  curl -sS -X PATCH "$API/scans/$SCAN" -H 'Content-Type: application/json' -d '{"status":"stopped"}' \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scan",d); print("scan status now", d.get("status"))' | tee -a $LOG
  exit 3
}
echo "$(date -u +%FT%TZ) guard start scan=$SCAN cap=$CAP model=$MODEL" | tee -a $LOG
while :; do
  ST=$(curl -sS "$API/scans/$SCAN" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scan",d); print(d.get("status"))')
  read U L R < <(usage || echo "None None None")
  BAD=$(echo "select id||':'||left(regexp_replace(coalesce(error,''),'[\r\n]+',' ','g'),160) from workflows.step_metadata
    where scan_id=$SCAN and status='failed' and error ~* '(refus|safety|data policy|no endpoints|zero data retention|402|insufficient credit|credit limit|key limit|provider)' limit 3;" | PSQL)
  OTHERM=$(echo "select distinct k from workflows.step_metadata, jsonb_object_keys(coalesce(raw_token_usage->'modelUsage','{}'::jsonb)) k
    where scan_id=$SCAN and k not ilike '%$(echo $MODEL | sed 's|.*/||')%';" | PSQL | tr '\n' ' ')
  NFAIL=$(echo "select count(*) from workflows.step_metadata where scan_id=$SCAN and status='failed';" | PSQL)
  echo "$(date -u +%FT%TZ) status=$ST usage=$U limit=$L remaining=$R failed=$NFAIL other_models=[${OTHERM}]" >> $LOG
  [ -n "$BAD" ] && stop_scan "provider/privacy/credit failure: $BAD"
  [ -n "${OTHERM// /}" ] && stop_scan "unexpected model in modelUsage: $OTHERM"
  python3 -c "import sys; sys.exit(0 if '$U' not in ('None','') and float('$U')>=float('$CAP') else 1)" && stop_scan "budget cap reached: usage $U >= $CAP"
  case "$ST" in completed|stopped|failed) echo "$(date -u +%FT%TZ) scan terminal: $ST (usage $U)" | tee -a $LOG; exit 0;; esac
  sleep 30
done
