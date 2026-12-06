#!/bin/bash
# Deploys deploy/security-coverage 9346975 (assessments backport, output-key fix, retry feedback fix, neutral batch size 20) between evaluation arms.
set -euo pipefail
cd /opt/open-kritt
API=http://127.0.0.1:3002/api; D=/var/log/okbench/sc
WANT=9346975d3416282635fb522e9381fc0d2fc10a5c; WANT_TREE=54fb6b113d7b0f161796d2dc732b93491984109d
for u in okbench-sc-arms okbench-sc-arms2; do systemctl is-active --quiet $u && { echo "supervisor $u still running"; exit 1; }; done
ACTIVE=$(curl -s "$API/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending","paused","post_processing","prewarming_cache") for s in d))')
[ "$ACTIVE" = 0 ] || { echo "active scans: $ACTIVE"; exit 1; }
TS=$(date -u +%Y%m%dT%H%M%SZ); B=/var/backups/openkritt/$TS-pre-assessments; mkdir -p $B; chmod 700 $B
docker exec open-kritt-db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -Fc' > $B/db.dump
sudo -u kritt git rev-parse HEAD > $B/git-head.txt; sudo -u kritt git diff > $B/worktree.diff; cp .env $B/env; chmod 600 $B/*
echo "backup $B: db $(stat -c %s $B/db.dump) bytes, head $(cat $B/git-head.txt | cut -c1-12)"
sudo -u kritt git fetch -q https://github.com/lda21/open-kritt +refs/heads/deploy/security-coverage:refs/remotes/fork/deploy/security-coverage
[ "$(sudo -u kritt git rev-parse refs/remotes/fork/deploy/security-coverage)" = $WANT ] || { echo "fetched head mismatch"; exit 1; }
[ "$(sudo -u kritt git rev-parse 'refs/remotes/fork/deploy/security-coverage^{tree}')" = $WANT_TREE ] || { echo "tree mismatch"; exit 1; }
sudo -u kritt git checkout -q -B deploy/security-coverage refs/remotes/fork/deploy/security-coverage
echo "now at $(sudo -u kritt git log --oneline -1)"; sudo -u kritt git status --short | head -5
docker compose restart backend engine
for i in $(seq 1 60); do curl -sf "$API/scans?limit=1" >/dev/null && break; sleep 5; done
curl -sf "$API/scans?limit=1" >/dev/null && echo "backend up after restart"
docker logs --since 10m open-kritt-backend 2>&1 | grep -iE "036|migrat|error" | tail -8
PSQL() { docker exec -i open-kritt-db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -At -F"|"' ; }
echo "select table_schema||'.'||table_name from information_schema.tables where table_name ilike '%assessment%' order by 1;" | PSQL | tr '\n' ' '; echo
echo "assessments API: $(curl -s -o /dev/null -w '%{http_code}' $API/assessments)"
sleep 20; docker logs --since 3m open-kritt-engine 2>&1 | grep -cE "Traceback|ImportError|ModuleNotFoundError" | sed 's/^/engine traceback lines: /'
docker logs --since 3m open-kritt-engine 2>&1 | tail -5 | cut -c1-200
# remaining arms: retryCount 2 (fail-fast steps lost a whole arm with 1)
python3 -c 'import json; d=json.load(open("/var/log/okbench/runtime-settings.json")); d["retryCount"]=2; json.dump(d,open("/var/log/okbench/sc/runtime-settings.json","w"),indent=2)'
sed -i 's#--data @/var/log/okbench/runtime-settings.json#--data @/var/log/okbench/sc/runtime-settings.json#' $D/start-sc-arm.sh
grep -c "/var/log/okbench/sc/runtime-settings.json" $D/start-sc-arm.sh
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' --data @$D/runtime-settings.json | python3 -c 'import json,sys; d=json.load(sys.stdin)["settings"]; v={k:d[k]["value"] for k in ("retryCount","cyberSafetyRetryCount","disableScanWebTools","harnessTimeoutSeconds")}; print(v); assert v["disableScanWebTools"] is True and v["cyberSafetyRetryCount"]==0'
echo "$(date -u +%FT%TZ) deployed $WANT (assessments backport, output-key fix, retry feedback fix, neutral batch 20); retryCount 2 for remaining arms; backup $B" >> $D/supervisor.log
