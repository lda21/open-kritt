#!/bin/bash
# Deploys deploy/security-coverage 45cc533 (assessment fixes for issues 1-8). No dependency or migration changes.
set -euo pipefail
cd /opt/open-kritt
API=http://127.0.0.1:3002/api; D=/var/log/okbench/sc
WANT=45cc5338e2b01aa35315808736949990bd0ab8ef; WANT_TREE=9cdd4aefb49884c5cbd18ddca302aa3ac2daab5a
ACTIVE=$(curl -s "$API/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending","paused","post_processing","prewarming_cache") for s in d))')
[ "$ACTIVE" = 0 ] || { echo "active scans: $ACTIVE"; exit 1; }
AACT=$(curl -s "$API/assessments?pageSize=200" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sum(a["status"] in ("pending","running") for a in d["items"]))')
[ "$AACT" = 0 ] || { echo "active assessments: $AACT"; exit 1; }
TS=$(date -u +%Y%m%dT%H%M%SZ); B=/var/backups/openkritt/$TS-pre-45cc533; mkdir -p $B; chmod 700 $B
docker exec open-kritt-db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -Fc' > $B/db.dump
sudo -u kritt git rev-parse HEAD > $B/git-head.txt; sudo -u kritt git diff > $B/worktree.diff; cp .env $B/env
cp /opt/open-kritt/.data/engine/engine-runtime.env $B/engine-runtime.env
curl -s $API/settings | python3 -c 'import json,sys; d=json.load(sys.stdin)["settings"]; json.dump({k:v["value"] for k,v in d.items()},sys.stdout,indent=1)' > $B/settings-before.json
chmod 600 $B/*
echo "backup $B: db $(stat -c %s $B/db.dump) bytes, head $(cut -c1-12 $B/git-head.txt)"
sudo -u kritt git fetch -q https://github.com/lda21/open-kritt +refs/heads/deploy/security-coverage:refs/remotes/fork/deploy/security-coverage
[ "$(sudo -u kritt git rev-parse refs/remotes/fork/deploy/security-coverage)" = $WANT ] || { echo "fetched head mismatch"; exit 1; }
[ "$(sudo -u kritt git rev-parse 'refs/remotes/fork/deploy/security-coverage^{tree}')" = $WANT_TREE ] || { echo "tree mismatch"; exit 1; }
echo "-- dependency/migration changes: $(sudo -u kritt git diff --name-only HEAD $WANT -- database backend/package.json engine/pyproject.toml docker-compose.yml 'engine/Dockerfile*' frontend | wc -l)"
sudo -u kritt git checkout -q -B deploy/security-coverage refs/remotes/fork/deploy/security-coverage
echo "now at $(sudo -u kritt git log --oneline -1)"; sudo -u kritt git status --short | head -5
docker compose restart backend engine
for i in $(seq 1 60); do curl -sf "$API/scans?limit=1" >/dev/null && break; sleep 5; done
curl -sf "$API/scans?limit=1" >/dev/null && echo "backend up after restart"
docker logs --since 5m open-kritt-backend 2>&1 | { grep -iE "migrat|error" || true; } | tail -4 | cut -c1-200
sleep 20
echo "engine traceback lines: $(docker logs --since 3m open-kritt-engine 2>&1 | grep -cE 'Traceback|ImportError|ModuleNotFoundError' || true)"
docker logs --since 3m open-kritt-engine 2>&1 | tail -6 | cut -c1-200
# restore any runtime setting the engine restart re-synced from its container environment
python3 - "$B/settings-before.json" <<'PY'
import json,sys,urllib.request
before=json.load(open(sys.argv[1]))
now={k:v["value"] for k,v in json.load(urllib.request.urlopen("http://127.0.0.1:3002/api/settings"))["settings"].items()}
diff={k:before[k] for k in before if now.get(k)!=before[k]}
print("settings changed by restart:", {k:(now.get(k),before[k]) for k in diff})
if diff:
    req=urllib.request.Request("http://127.0.0.1:3002/api/settings",data=json.dumps(diff).encode(),method="PATCH",headers={"Content-Type":"application/json"})
    urllib.request.urlopen(req).read()
after={k:v["value"] for k,v in json.load(urllib.request.urlopen("http://127.0.0.1:3002/api/settings"))["settings"].items()}
assert after==before, {k:(after.get(k),before[k]) for k in before if after.get(k)!=before[k]}
assert after["disableScanWebTools"] is True and after["cyberSafetyRetryCount"]==0
print("settings restored and match pre-deploy values")
PY
docker exec open-kritt-engine python3 -c 'from open_kritt_engine.scan_isolation import scan_web_tools_disabled as f; print("engine sees web tools disabled:", f(data_dir="/data"))'
docker exec open-kritt-engine python3 -c 'from open_kritt_engine.assessments.validation import COMPONENT_AFFECTED, MAX_COMPONENT_GROUP; from open_kritt_engine.assessments.dedupe import ADVISORY_ID_PATTERN; print("new engine code loaded:", sorted(COMPONENT_AFFECTED), MAX_COMPONENT_GROUP)'
echo "assessments API: $(curl -s -o /dev/null -w '%{http_code}' $API/assessments) report(1): $(curl -s -o /dev/null -w '%{http_code}' $API/assessments/1/report)"
echo "egress proxy: $(docker inspect open-kritt-egress-proxy --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -E '^EGRESS_PROXY_ALLOW=')"
echo "egress guard: $(systemctl is-active openkritt-egress-guard.service); IMDS drop rules: $(iptables -S DOCKER-USER | grep -c 169.254.169.254)"
echo "tailscale: $(tailscale funnel status 2>&1 | head -1)"
echo "$(date -u +%FT%TZ) deployed $WANT (assessment fixes 1-8); settings preserved; backup $B" >> $D/supervisor.log
