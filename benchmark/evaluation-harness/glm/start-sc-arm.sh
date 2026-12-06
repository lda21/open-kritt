#!/bin/bash
# Starts one security-coverage evaluation arm on dvna-bench: GLM via OpenRouter, Claude Code harness,
# neutral severity ranker (id 2), web tools disabled, egress through the allowlist proxy.
# Usage: start-sc-arm.sh <arm-name> <workflow-id> <guard-cap-usd> [sca-config.json]
# Prints the scan id on the last line. Never prints credentials.
set -eu
NAME=$1; WF=$2; CAP=$3; SCA=${4:-}
MODEL=z-ai/glm-5.3
OUT=/var/log/okbench/sc; API=http://127.0.0.1:3002/api; S=$OUT/$NAME; mkdir -p $S; chmod 700 $OUT $S
cd /opt/open-kritt
ACTIVE=$(curl -s "$API/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending","paused") for s in d))')
[ "$ACTIVE" = 0 ] || { echo "active scans exist: $ACTIVE"; exit 1; }
# isolation preconditions (fail closed)
grep -qx 'ENGINE_SCAN_EGRESS_MODE=proxy' .env || { echo "egress mode is not proxy"; exit 1; }
grep -qx 'ENGINE_SCAN_EGRESS_ALLOW=openrouter.ai:443' .env || { echo "egress allowlist changed"; exit 1; }
[ "$(docker inspect -f '{{.State.Running}}' open-kritt-egress-proxy)" = true ] || { echo "egress proxy not running"; exit 1; }
( cd local_repos/dvna-bench && find . -type f -not -path './.git/*' -print0 | sort -z | xargs -0 sha256sum ) > $S/dvna-manifest.txt
echo "dvna files=$(wc -l < $S/dvna-manifest.txt) same_as_glm53=$(cmp -s /var/log/okbench/glm53/dvna-manifest.txt $S/dvna-manifest.txt 2>/dev/null && echo yes || echo unknown)"
{ echo "git=$(sudo -u kritt git rev-parse HEAD) branch=$(sudo -u kritt git rev-parse --abbrev-ref HEAD)"; grep -E '^ENGINE_(SCAN_RUNNER_IMAGE|CYBER_SAFETY_RETRY_COUNT|SCAN_EGRESS_MODE|SCAN_EGRESS_ALLOW)=' .env; docker compose ps --format '{{.Service}} {{.Image}}'; } > $S/deployment-before.txt
curl -s $API/settings > $S/settings-before.json
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' --data @/var/log/okbench/sc/runtime-settings.json > $S/settings-applied.json
python3 -c '
import json,sys; d=json.load(open(sys.argv[1]))["settings"]; v={k:d[k]["value"] for k in ("workerCount","maxConcurrentScans","maxWorkersPerScan","retryCount","cyberSafetyRetryCount","harnessTimeoutSeconds","disableScanWebTools")}
print(v); assert v["disableScanWebTools"] is True and v["cyberSafetyRetryCount"]==0, "isolation/retry settings wrong"' $S/settings-applied.json
docker exec -i open-kritt-engine sh -c 'K=$(python3 -c "import json,os
p=os.getenv(\"OPEN_KRITT_PROVIDER_CREDENTIALS_PATH\",\"/credentials/providers.json\")
print((json.load(open(p)).get(\"credentials\") or {}).get(\"openrouter\",\"\").strip())"); curl -sS -m 20 -H "Authorization: Bearer $K" https://openrouter.ai/api/v1/key' \
 | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d.get("usage"))' > $S/key-usage-before.txt
echo "key usage before: $(cat $S/key-usage-before.txt)"
MODEL=$MODEL WF=$WF SCA=$SCA python3 - "$S" <<'PY'
import json, sys, os, urllib.request
S=sys.argv[1]; API="http://127.0.0.1:3002/api"
s3=json.load(urllib.request.urlopen(API+"/scans/3")); s3=s3.get("scan",s3)
rk=json.load(urllib.request.urlopen(API+"/severity-rankers")); rk=rk.get("items",rk.get("severityRankers",rk)) if isinstance(rk,dict) else rk
neutral=[r for r in rk if str(r["id"])=="2" and r.get("mode")=="neutral"]
assert len(neutral)==1, "neutral ranker 2 not found"
cfg=s3["configuration"]
conf={"repeat_runs":1,"post_script_ids":cfg["post_script_ids"]}
if os.environ.get("SCA"):
    conf.update(json.load(open(os.environ["SCA"])))
body={"workflowId":int(os.environ["WF"]),"postScriptId":s3["postScriptId"],"agentSkillIds":[],"launchPolicy":"queue",
 "repo_kind":s3["repoKind"],"repo_full":s3["repoFull"],"repo_scope":s3["repoScope"],"dependencies":[],
 "configuration":conf,"model":os.environ["MODEL"],"model_provider":"openrouter","harness":"claude-code","thinking_effort":"high",
 "post_processing_thinking_effort":cfg.get("post_processing_thinking_effort","high"),
 "severity_ranker":neutral[0]["content"],"severity_ranker_mode":"neutral","jobLimit":300,"extra":{}}
json.dump(body,open(S+"/scan.json","w"),indent=1)
PY
date -u +%FT%TZ > $S/started-at.txt
curl -s -X POST $API/scans -H 'Content-Type: application/json' --data @$S/scan.json > $S/scan-created.json
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("scan",d); print("scan", d.get("id"), d.get("status"), d.get("workflowId"), d.get("model"), d.get("severityRankerMode"), d.get("errors") or "")' $S/scan-created.json
SID=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("scan",d); print(d.get("id") or "")' $S/scan-created.json)
[ -n "$SID" ] && [ "$SID" != None ] || { echo "scan not created"; exit 1; }
echo $SID > $S/scan-id
echo $SID
