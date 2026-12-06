#!/bin/bash
# Guard + auto-resume supervisor for one GLM scan. Runs on the host as root.
# Usage: glm-supervise.sh <scan_id> <usage_cap_usd> <expected_model> <max_resumes>
# Stops the scan (exit 3) on provider refusal / privacy-routing / credit errors, an unexpected model, or the budget cap.
# If the scan FAILS only because a job's output failed schema validation, it takes a DB backup and
# resumes the scan with OpenKritt's native failed -> pending transition (no code or DB edits), up to max_resumes times.
set -u
SCAN=$1; CAP=$2; MODEL=$3; MAXR=$4
API=http://127.0.0.1:3002/api
LOG=/var/log/okbench/glm/supervise-scan$SCAN.log
BK=/var/backups/openkritt
PSQL() { docker exec -i open-kritt-db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -At -F"|"' ; }
usage() {
  docker exec -i open-kritt-engine sh -c 'K=$(python3 -c "import json,os
p=os.getenv(\"OPEN_KRITT_PROVIDER_CREDENTIALS_PATH\",\"/credentials/providers.json\")
print((json.load(open(p)).get(\"credentials\") or {}).get(\"openrouter\",\"\").strip())"); curl -sS -m 20 -H "Authorization: Bearer $K" https://openrouter.ai/api/v1/key' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d.get("usage"), d.get("limit"), d.get("limit_remaining"))'
}
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $LOG; }
stop_scan() {
  log "STOP: $*"
  curl -sS -X PATCH "$API/scans/$SCAN" -H 'Content-Type: application/json' -d '{"status":"stopped"}' \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scan",d); print("scan status now", d.get("status"))' | tee -a $LOG
  exit 3
}
RESUMES=0
log "supervisor start scan=$SCAN cap=$CAP model=$MODEL max_resumes=$MAXR"
while :; do
  ST=$(curl -sS "$API/scans/$SCAN" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scan",d); print(d.get("status"))')
  read U L R < <(usage || echo "None None None")
  BAD=$(echo "select id||':'||left(regexp_replace(coalesce(error,''),'[\r\n]+',' ','g'),160) from workflows.step_metadata
    where scan_id=$SCAN and status='failed' and error ~* '(refus|safety|data policy|no endpoints|zero data retention|\m402\M|insufficient credit|credit limit|key limit|provider|rate.?limit|\m429\M)' limit 3;" | PSQL)
  OTHERM=$(echo "select distinct k from workflows.step_metadata, jsonb_object_keys(coalesce(raw_token_usage->'modelUsage','{}'::jsonb)) k
    where scan_id=$SCAN and k not ilike '%$(echo $MODEL | sed 's|.*/||')%';" | PSQL | tr '\n' ' ')
  NFAIL=$(echo "select count(*) from workflows.step_metadata where scan_id=$SCAN and status='failed';" | PSQL)
  echo "$(date -u +%FT%TZ) status=$ST usage=$U limit=$L remaining=$R failed_attempts=$NFAIL resumes=$RESUMES other_models=[${OTHERM}]" >> $LOG
  [ -n "$BAD" ] && stop_scan "provider/privacy/credit/rate failure: $BAD"
  [ -n "${OTHERM// /}" ] && stop_scan "unexpected model in modelUsage: $OTHERM"
  python3 -c "import sys; sys.exit(0 if '$U' not in ('None','') and float('$U')>=float('$CAP') else 1)" && stop_scan "budget cap reached: usage $U >= $CAP"
  case "$ST" in
    completed|stopped) log "scan terminal: $ST (usage $U, resumes $RESUMES)"; exit 0;;
    failed)
      REASON=$(echo "select coalesce(reasoning->>'error','') from public.scans where id=$SCAN;" | PSQL | tr '\n' ' ')
      log "scan failed: $REASON"
      if echo "$REASON" | grep -Eqi "is a required property|no usable structured|invalid_output|is not of type|additional properties|is not one of|does not match" \
         && ! echo "$REASON" | grep -Eqi "refus|safety|data policy|no endpoints|\b402\b|credit|provider|rate.?limit|\b429\b"; then
        if [ $RESUMES -ge $MAXR ]; then log "max resumes ($MAXR) reached; leaving scan failed"; exit 4; fi
        TS=$(date -u +%Y%m%dT%H%M%SZ); D=$BK/$TS-scan$SCAN-pre-resume-$((RESUMES+1)); mkdir -p $D; chmod 700 $D
        docker exec open-kritt-db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -Fc' > $D/db.dump
        echo "$REASON" > $D/failure-reason.txt
        RESUMES=$((RESUMES+1))
        OUT=$(curl -sS -X PATCH "$API/scans/$SCAN" -H 'Content-Type: application/json' -d '{"status":"pending"}' \
          | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scan",d); print(d.get("status"), d.get("error") or "")')
        log "RESUME $RESUMES (backup $D): scan status now $OUT"
      else
        log "failure is not an output-validation error; not resuming"; exit 5
      fi;;
  esac
  sleep 30
done
