#!/bin/bash
# Deploys deploy/security-coverage 8cc1f7b (flat assessment answers recognized by the harness;
# also c23d86a sticky web-tools switch and 705228b ranking reserve) while assessment 1 is stopped.
set -euo pipefail
cd /opt/open-kritt
API=http://127.0.0.1:3002/api; D=/var/log/okbench/sc
WANT=8cc1f7bcfb839edf53f197089a253f79ab543469; WANT_TREE=6ecd8039157cdc3c1de72bb2a75a3f0f30ba9a32
PSQL() { docker exec -i open-kritt-db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -At -F"|"' ; }
for u in okbench-sc-arms okbench-sc-arms2 okbench-sc-arms3 okbench-assess okbench-assess2; do
  systemctl is-active --quiet $u && { echo "unit $u still running"; exit 1; }
done
ACTIVE=$(curl -s "$API/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending","paused","post_processing","prewarming_cache") for s in d))')
[ "$ACTIVE" = 0 ] || { echo "active scans: $ACTIVE"; exit 1; }
[ "$(echo "select status from public.security_assessments where id=1;" | PSQL)" = stopped ] || { echo "assessment 1 not stopped"; exit 1; }
[ "$(echo "select count(*) from workflows.assessment_jobs where status='running';" | PSQL)" = 0 ] || { echo "assessment job still running"; exit 1; }
TS=$(date -u +%Y%m%dT%H%M%SZ); B=/var/backups/openkritt/$TS-pre-harness-fix; mkdir -p $B; chmod 700 $B
docker exec open-kritt-db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -Fc' > $B/db.dump
sudo -u kritt git rev-parse HEAD > $B/git-head.txt; sudo -u kritt git diff > $B/worktree.diff; cp .env $B/env; chmod 600 $B/*
echo "backup $B: db $(stat -c %s $B/db.dump) bytes, head $(cut -c1-12 $B/git-head.txt)"
sudo -u kritt git fetch -q https://github.com/lda21/open-kritt +refs/heads/deploy/security-coverage:refs/remotes/fork/deploy/security-coverage
[ "$(sudo -u kritt git rev-parse refs/remotes/fork/deploy/security-coverage)" = $WANT ] || { echo "fetched head mismatch"; exit 1; }
[ "$(sudo -u kritt git rev-parse 'refs/remotes/fork/deploy/security-coverage^{tree}')" = $WANT_TREE ] || { echo "tree mismatch"; exit 1; }
sudo -u kritt git checkout -q -B deploy/security-coverage refs/remotes/fork/deploy/security-coverage
echo "now at $(sudo -u kritt git log --oneline -1)"; sudo -u kritt git status --short | head -5
docker compose restart backend engine
for i in $(seq 1 60); do curl -sf "$API/scans?limit=1" >/dev/null && break; sleep 5; done
curl -sf "$API/scans?limit=1" >/dev/null && echo "backend up after restart"
sleep 15
echo "engine traceback lines: $(docker logs --since 3m open-kritt-engine 2>&1 | grep -cE 'Traceback|ImportError|ModuleNotFoundError' || true)"
# The engine must run the new extraction code.
docker exec open-kritt-engine python3 -c 'from open_kritt_engine.harnesses import _schema_answer_keys; from open_kritt_engine.assessments.validation import validation_schema; print("fix loaded; validation answer keys:", len(_schema_answer_keys(validation_schema())))'
# Replay: the rejected job-30 answer must now be extracted and must match the validation schema.
R=$(ls -td /data/model-error-outputs/*assessment_validation-scan-8-metadata-30-attempt-3 2>/dev/null | head -1 || true)
docker exec -i open-kritt-engine python3 - <<'PY'
import glob
from jsonschema import Draft202012Validator
from open_kritt_engine.harnesses import _extract_json_from_claude_stream
from open_kritt_engine.assessments.validation import validation_schema
paths = sorted(glob.glob("/data/model-error-outputs/*assessment_validation-scan-8-metadata-30-attempt-*/stdout.txt"))
for path in paths:
    stdout = open(path, encoding="utf-8", errors="replace").read()
    try:
        payload, _ = _extract_json_from_claude_stream(stdout, provider="openrouter", schema=validation_schema())
    except Exception as exc:
        print("replay", path.split("-attempt-")[-1], "still rejected:", type(exc).__name__)
        continue
    errors = list(Draft202012Validator(validation_schema()).iter_errors(payload))
    print("replay", path.split("-attempt-")[-1], "extracted; verdict", payload.get("verdict"), "schema errors", len(errors))
PY
# Isolation settings: re-assert and verify.
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' --data @$D/runtime-settings.json | python3 -c 'import json,sys; d=json.load(sys.stdin)["settings"]; v={k:d[k]["value"] for k in ("retryCount","cyberSafetyRetryCount","disableScanWebTools","harnessTimeoutSeconds")}; print(v); assert v["disableScanWebTools"] is True and v["cyberSafetyRetryCount"]==0'
[ "$(docker exec open-kritt-engine printenv ENGINE_SCAN_EGRESS_MODE)" = proxy ] && echo "egress mode proxy"
[ "$(docker inspect -f '{{.State.Running}}' open-kritt-egress-proxy)" = true ] && echo "egress proxy running"
echo "egress guard: $(systemctl is-active openkritt-egress-guard.service); IMDS drop rules: $(iptables -S DOCKER-USER | grep -c 169.254.169.254)"
echo "$(date -u +%FT%TZ) deployed $WANT (flat assessment answers fix, sticky web tools, ranking reserve); backup $B" >> $D/supervisor.log
