#!/bin/bash
# Resumes scan 12 (W7, ranker only) then scan 11 (W1) under the budget guard, then continues the remaining arms.
set -u
OUT=/var/log/okbench/sc; API=http://127.0.0.1:3002/api; LOG=$OUT/supervisor.log; GLOBAL_CAP=${GLOBAL_CAP:-37}
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $LOG; }
usage() { docker exec -i open-kritt-engine sh -c 'K=$(python3 -c "import json,os
p=os.getenv(\"OPEN_KRITT_PROVIDER_CREDENTIALS_PATH\",\"/credentials/providers.json\")
print((json.load(open(p)).get(\"credentials\") or {}).get(\"openrouter\",\"\").strip())"); curl -sS -m 20 -H "Authorization: Bearer $K" https://openrouter.ai/api/v1/key' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["usage"])'; }
assert_isolation() {
  curl -s $API/settings | python3 -c 'import json,sys; d=json.load(sys.stdin)["settings"]; assert d["disableScanWebTools"]["value"] is True and d["cyberSafetyRetryCount"]["value"]==0' \
    || { log "isolation settings wrong; halting chain"; exit 4; }
  grep -qx "ENGINE_SCAN_EGRESS_MODE=proxy" /opt/open-kritt/.env && grep -qx "ENGINE_SCAN_EGRESS_ALLOW=openrouter.ai:443" /opt/open-kritt/.env \
    && [ "$(docker exec open-kritt-engine printenv ENGINE_SCAN_EGRESS_MODE)" = proxy ] \
    && [ "$(docker inspect -f '{{.State.Running}}' open-kritt-egress-proxy)" = true ] \
    || { log "egress isolation not in place; halting chain"; exit 4; }
}
resume() { curl -s -X PATCH $API/scans/$1 -H 'Content-Type: application/json' -d '{"status":"pending"}' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scan",d); print(d.get("status"))'; }
cap() { python3 -c "print(round(min($1+$2, $GLOBAL_CAP),4))"; }

touch $OUT/STOP
assert_isolation
U=$(usage) || { log "cannot read key usage; halting chain"; exit 2; }
C=$(cap $U 0.6); log "resume chain: scan 12 (w7 ranker) usage=$U cap=$C -> $(resume 12)"
bash $OUT/attach-arm.sh w7-controls-logging 12 $C; RC=$?
[ $RC -eq 0 ] || { log "chain halted after scan 12 (rc=$RC)"; exit $RC; }

assert_isolation
U=$(usage) || { log "cannot read key usage; halting chain"; exit 2; }
C=$(cap $U 2.5); log "resume chain: scan 11 (w1) usage=$U cap=$C -> $(resume 11)"
rm -f $OUT/STOP
exec bash $OUT/attach-arm.sh w1-authn-authz 11 $C
