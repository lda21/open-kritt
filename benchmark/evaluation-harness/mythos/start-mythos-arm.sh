#!/bin/bash
# Starts one Mythos 5.2 arm on dvna-bench: Claude subscription, Claude Code harness, neutral severity ranker
# v2 (id 3), web tools disabled, egress through the Claude-only proxy (api.anthropic.com:443). Same scan
# configuration as the GLM 5.3 and GPT-6 Sol arms except model, provider and harness (no access program:
# that is a Codex feature).
# Usage: start-mythos-arm.sh <arm-name> <workflow-id> [sca-config.json] [job-limit]
# Prints the scan id on the last line. Never prints credentials or account labels.
set -eu
NAME=$1; WF=$2; SCA=${3:-}; JOBS=${4:-300}
D=/var/log/okbench/mythos; API=http://127.0.0.1:3002/api; S=$D/$NAME; mkdir -p $S; chmod 700 $D $S
cd /opt/open-kritt
ACTIVE=$(curl -s "$API/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending","paused","post_processing","prewarming_cache") for s in d))')
[ "$ACTIVE" = 0 ] || { echo "active scans exist: $ACTIVE"; exit 1; }
# isolation preconditions (fail closed)
grep -qx 'ENGINE_SCAN_EGRESS_MODE=proxy' .env && grep -qx 'ENGINE_SCAN_EGRESS_ALLOW=openrouter.ai:443' .env \
  && grep -qx 'ENGINE_SCAN_EGRESS_ALLOW_CODEX=chatgpt.com:443' .env && grep -qx 'ENGINE_SCAN_EGRESS_ALLOW_CLAUDE=api.anthropic.com:443' .env \
  || { echo "egress configuration changed"; exit 1; }
[ "$(docker inspect -f '{{.State.Running}}' open-kritt-egress-proxy-claude)" = true ] || { echo "claude egress proxy not running"; exit 1; }
[ "$(docker inspect open-kritt-egress-proxy-claude --format '{{range .Config.Env}}{{println .}}{{end}}' | grep '^EGRESS_PROXY_ALLOW=')" = "EGRESS_PROXY_ALLOW=api.anthropic.com:443" ] || { echo "claude proxy allowlist changed"; exit 1; }
docker exec open-kritt-engine python3 -c '
from open_kritt_engine.scan_isolation import read_scan_egress_settings as r, scan_web_tools_disabled as w
s=r(); p=dict(s.provider_proxies)
assert s.mode=="proxy" and s.error is None and p.get("claude")=="open-kritt-egress-proxy-claude" and p.get("codex")=="open-kritt-egress-proxy-codex", s
assert w(data_dir="/data") is True' || { echo "engine egress/web-tool settings wrong"; exit 1; }
( cd local_repos/dvna-bench && find . -type f -not -path './.git/*' -print0 | sort -z | xargs -0 sha256sum ) > $S/dvna-manifest.txt
cmp -s /var/log/okbench/glm53/dvna-manifest.txt $S/dvna-manifest.txt || { echo "dvna-bench differs from the frozen input"; exit 1; }
{ echo "git=$(sudo -u kritt git rev-parse HEAD) branch=$(sudo -u kritt git rev-parse --abbrev-ref HEAD)"; grep -E '^ENGINE_(SCAN_RUNNER_IMAGE|CYBER_SAFETY_RETRY_COUNT|SCAN_EGRESS_MODE|SCAN_EGRESS_ALLOW|SCAN_EGRESS_ALLOW_CODEX|SCAN_EGRESS_ALLOW_CLAUDE|SCAN_EGRESS_PROVIDER_PROXIES)=' .env; docker compose ps --format '{{.Service}} {{.Image}}'; } > $S/deployment-before.txt
curl -s $API/settings > $S/settings-before.json
python3 -c '
import json,sys; d=json.load(open(sys.argv[1]))["settings"]; v={k:d[k]["value"] for k in ("workerCount","maxConcurrentScans","maxWorkersPerScan","retryCount","cyberSafetyRetryCount","harnessTimeoutSeconds","disableScanWebTools","codexMaxSubagentsPerSession")}
print(v); assert v["disableScanWebTools"] is True and v["cyberSafetyRetryCount"]==0, "isolation/retry settings wrong"' $S/settings-before.json
WF=$WF SCA=$SCA JOBS=$JOBS python3 - "$S" <<'PY'
import json, sys, os, hashlib, urllib.request
S=sys.argv[1]; API="http://127.0.0.1:3002/api"
s3=json.load(urllib.request.urlopen(API+"/scans/3")); s3=s3.get("scan",s3)
rk=json.load(urllib.request.urlopen(API+"/severity-rankers")); rk=rk.get("items",rk.get("severityRankers",rk)) if isinstance(rk,dict) else rk
ranker=[r for r in rk if str(r["id"])=="3" and r.get("mode")=="neutral"]
assert len(ranker)==1 and hashlib.sha256(ranker[0]["content"].encode()).hexdigest().startswith("2332c570cd2712ad"), "ranker v2 (id 3) missing or changed"
cfg=s3["configuration"]
conf={"repeat_runs":1,"post_script_ids":cfg["post_script_ids"]}
if os.environ.get("SCA"):
    conf.update(json.load(open(os.environ["SCA"])))
body={"workflowId":int(os.environ["WF"]),"postScriptId":s3["postScriptId"],"agentSkillIds":[],"launchPolicy":"queue",
 "repo_kind":s3["repoKind"],"repo_full":s3["repoFull"],"repo_scope":s3["repoScope"],"dependencies":[],
 "configuration":conf,"model":"claude-mythos-5-2","model_provider":"claude","harness":"claude-code","thinking_effort":"high",
 "post_processing_thinking_effort":cfg.get("post_processing_thinking_effort","high"),
 "severity_ranker":ranker[0]["content"],"severity_ranker_mode":"neutral","jobLimit":int(os.environ["JOBS"]),"extra":{}}
json.dump(body,open(S+"/scan.json","w"),indent=1)
PY
date -u +%FT%TZ > $S/started-at.txt
curl -s -X POST $API/scans -H 'Content-Type: application/json' --data @$S/scan.json > $S/scan-created.json
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("scan",d); print("scan", d.get("id"), d.get("status"), d.get("workflowId"), d.get("model"), d.get("harness"), d.get("severityRankerMode"), d.get("errors") or "")' $S/scan-created.json
SID=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("scan",d); print(d.get("id") or "")' $S/scan-created.json)
[ -n "$SID" ] && [ "$SID" != None ] || { echo "scan not created"; exit 1; }
echo $SID > $S/scan-id
echo $SID
