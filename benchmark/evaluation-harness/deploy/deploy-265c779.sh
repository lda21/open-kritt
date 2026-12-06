#!/bin/bash
# Deploys deploy/security-coverage 265c779: assessment access programs, account-wide rate-limit waits,
# stop on cyber blocks, assessment workers setting, per-provider egress policies.
# Starts only the Codex egress proxy; the Claude proxy stays stopped until the Mythos run.
set -euo pipefail
cd /opt/open-kritt
API=http://127.0.0.1:3002/api; D=/var/log/okbench/sc
WANT=265c7790931099539fdf97a8fea6b6d274e8c1e7; WANT_TREE=87236256c3f304fb2afbb81022e0fa9973c836ce
ACTIVE=$(curl -s "$API/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending","paused","post_processing","prewarming_cache") for s in d))')
[ "$ACTIVE" = 0 ] || { echo "active scans: $ACTIVE"; exit 1; }
AACT=$(curl -s "$API/assessments?pageSize=200" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sum(a["status"] in ("pending","running") for a in d["items"]))')
[ "$AACT" = 0 ] || { echo "active assessments: $AACT"; exit 1; }
TS=$(date -u +%Y%m%dT%H%M%SZ); B=/var/backups/openkritt/$TS-pre-265c779; mkdir -p $B; chmod 700 $B
docker exec open-kritt-db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -Fc' > $B/db.dump
sudo -u kritt git rev-parse HEAD > $B/git-head.txt; sudo -u kritt git diff > $B/worktree.diff; cp -p .env $B/env
cp /opt/open-kritt/.data/engine/engine-runtime.env $B/engine-runtime.env
docker inspect open-kritt-engine --format '{{json .Config.Env}}' > $B/engine-container-env.json
curl -s $API/settings | python3 -c 'import json,sys; d=json.load(sys.stdin)["settings"]; json.dump({k:v["value"] for k,v in d.items()},sys.stdout,indent=1)' > $B/settings-before.json
chmod 600 $B/*
echo "backup $B: db $(stat -c %s $B/db.dump) bytes, head $(cut -c1-12 $B/git-head.txt)"

sudo -u kritt git fetch -q https://github.com/lda21/open-kritt +refs/heads/deploy/security-coverage:refs/remotes/fork/deploy/security-coverage
[ "$(sudo -u kritt git rev-parse refs/remotes/fork/deploy/security-coverage)" = $WANT ] || { echo "fetched head mismatch"; exit 1; }
[ "$(sudo -u kritt git rev-parse 'refs/remotes/fork/deploy/security-coverage^{tree}')" = $WANT_TREE ] || { echo "tree mismatch"; exit 1; }
echo "-- changed dependency/migration files: $(sudo -u kritt git diff --name-only HEAD $WANT -- database backend/package.json engine/pyproject.toml 'engine/Dockerfile*' | wc -l)"
sudo -u kritt git checkout -q -B deploy/security-coverage refs/remotes/fork/deploy/security-coverage
echo "now at $(sudo -u kritt git log --oneline -1)"; sudo -u kritt git status --short | head -5

# Per-provider egress policies. The default proxy keeps openrouter.ai:443 only.
add_env() { grep -q "^$1=" .env && sed -i "s|^$1=.*|$1=$2|" .env || printf '%s=%s\n' "$1" "$2" >> .env; }
add_env ENGINE_SCAN_EGRESS_PROVIDER_PROXIES codex=open-kritt-egress-proxy-codex,claude=open-kritt-egress-proxy-claude
add_env ENGINE_SCAN_EGRESS_ALLOW_CODEX chatgpt.com:443
add_env ENGINE_SCAN_EGRESS_ALLOW_CLAUDE api.anthropic.com:443
grep -E '^ENGINE_SCAN_EGRESS_' .env

docker compose --profile egress-proxy-codex up -d --no-build --no-deps egress-proxy-codex
docker compose up -d --no-build --no-deps engine
docker compose restart backend
for i in $(seq 1 60); do curl -sf "$API/scans?limit=1" >/dev/null && break; sleep 5; done
curl -sf "$API/scans?limit=1" >/dev/null && echo "backend up"
docker logs --since 5m open-kritt-backend 2>&1 | { grep -iE "migrat|error" || true; } | tail -4 | cut -c1-200
sleep 25
echo "engine traceback lines: $(docker logs --since 3m open-kritt-engine 2>&1 | grep -cE 'Traceback|ImportError|ModuleNotFoundError' || true)"
docker logs --since 3m open-kritt-engine 2>&1 | tail -5 | cut -c1-200

# Runtime settings: keep the pre-deploy values; the new assessmentWorkers setting starts at its default.
python3 - "$B/settings-before.json" <<'PY'
import json,sys,urllib.request
before=json.load(open(sys.argv[1]))
get=lambda: {k:v["value"] for k,v in json.load(urllib.request.urlopen("http://127.0.0.1:3002/api/settings"))["settings"].items()}
now=get()
diff={k:before[k] for k in before if now.get(k)!=before[k]}
print("settings changed by the recreate:", {k:(now.get(k),before[k]) for k in diff})
if diff:
    req=urllib.request.Request("http://127.0.0.1:3002/api/settings",data=json.dumps(diff).encode(),method="PATCH",headers={"Content-Type":"application/json"})
    urllib.request.urlopen(req).read()
after=get()
assert all(after.get(k)==before[k] for k in before), {k:(after.get(k),before[k]) for k in before if after.get(k)!=before[k]}
assert after["disableScanWebTools"] is True and after["cyberSafetyRetryCount"]==0
print("settings match pre-deploy values; new keys:", {k:after[k] for k in after if k not in before})
PY

docker exec open-kritt-engine python3 -c '
from open_kritt_engine.scan_isolation import read_scan_egress_settings as r, scan_web_tools_disabled as w
s=r(); print("engine egress:", s.mode, s.container, dict(s.provider_proxies), "error:", s.error, "| web tools disabled:", w(data_dir="/data"))
from open_kritt_engine.assessments.processor import MAX_RATE_LIMIT_DEFERRALS, CYBER_SAFETY_BLOCK_MARKER; print("new assessment code:", MAX_RATE_LIMIT_DEFERRALS)'

for C in open-kritt-egress-proxy open-kritt-egress-proxy-codex; do
  echo "$C: $(docker inspect $C --format 'user={{.Config.User}} ro={{.HostConfig.ReadonlyRootfs}} capdrop={{.HostConfig.CapDrop}} secopt={{.HostConfig.SecurityOpt}} mem={{.HostConfig.Memory}} ports={{json .HostConfig.PortBindings}} {{range .Config.Env}}{{if eq (index (split . "=") 0) "EGRESS_PROXY_ALLOW"}}{{.}}{{end}}{{end}}')"
done
if docker inspect open-kritt-egress-proxy-claude >/dev/null 2>&1; then echo "claude proxy unexpectedly present"; else echo "claude proxy: not running (Claude runners fail closed until the Mythos run)"; fi

# Live isolation check: one throwaway internal network per policy, no model call and no credentials.
probe() { # $1 proxy container, $2.. hosts
  local C=$1; shift; local NET=open-kritt-scan-egress-selftest-$RANDOM
  docker network create --internal --label open-kritt.scan-sandbox=1 $NET >/dev/null
  docker network connect --alias open-kritt-egress-proxy $NET $C
  docker run --rm --network $NET --cap-drop ALL --security-opt no-new-privileges:true --user 65534:65534 --read-only \
    -e HTTPS_PROXY=http://open-kritt-egress-proxy:3128 --entrypoint python3 open-kritt-engine:daybreak-3257199 -c '
import sys,urllib.request,urllib.error
for h in sys.argv[1:]:
    try: c=urllib.request.urlopen("https://"+h+"/",timeout=15).status; r="tunnel ok, http %s"%c
    except urllib.error.HTTPError as e: r="tunnel ok, http %s"%e.code
    except Exception as e: r="refused: "+str(e)[:80]
    print("  ",h,"->",r)' "$@" || true
  docker network disconnect -f $NET $C; docker network rm $NET >/dev/null
}
echo "via codex proxy:"; probe open-kritt-egress-proxy-codex chatgpt.com openrouter.ai api.anthropic.com
echo "via default proxy:"; probe open-kritt-egress-proxy openrouter.ai chatgpt.com
docker logs --since 2m open-kritt-egress-proxy-codex 2>&1 | tail -3 | cut -c1-220

echo "egress guard: $(systemctl is-active openkritt-egress-guard.service); IMDS drop rules: $(iptables -S DOCKER-USER | grep -c 169.254.169.254)"
echo "tailscale: $(tailscale funnel status 2>&1 | head -1)"
echo "assessments API: $(curl -s -o /dev/null -w '%{http_code}' $API/assessments) report(1): $(curl -s -o /dev/null -w '%{http_code}' $API/assessments/1/report)"
echo "$(date -u +%FT%TZ) deployed $WANT (assessment access programs, rate-limit waits, cyber-block stop, per-provider egress; codex proxy started); backup $B" >> $D/supervisor.log
echo DEPLOY_DONE
