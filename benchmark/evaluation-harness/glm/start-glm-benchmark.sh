#!/bin/bash
# Starts a GLM DVNA benchmark (OpenRouter, Claude Code harness) with scan 3's configuration.
# Usage: start-glm-benchmark.sh <model> <outdir-name> <guard-cap-usd>
set -eu
MODEL=$1; NAME=$2; CAP=$3
OUT=/var/log/okbench; API=http://127.0.0.1:3002/api; S=$OUT/$NAME; mkdir -p $S; chmod 700 $OUT $S
cd /opt/open-kritt
ACTIVE=$(curl -s "$API/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending","paused") for s in d))')
[ "$ACTIVE" = 0 ] || { echo "active scans exist: $ACTIVE"; exit 1; }
( cd local_repos/dvna-bench && find . -type f -not -path './.git/*' -print0 | sort -z | xargs -0 sha256sum ) > $S/dvna-manifest.txt
echo "dvna files=$(wc -l < $S/dvna-manifest.txt) tree_sha256=$(sha256sum $S/dvna-manifest.txt | cut -c1-64)" | tee $S/dvna-snapshot.txt
for P in mythos sol; do [ -f $OUT/$P/dvna-manifest.txt ] && echo "same snapshot as $P: $(cmp -s $OUT/$P/dvna-manifest.txt $S/dvna-manifest.txt && echo yes || echo NO)"; done
{ echo "git=$(sudo -u kritt git rev-parse HEAD) branch=$(sudo -u kritt git rev-parse --abbrev-ref HEAD)"; grep -E '^ENGINE_(SCAN_RUNNER_IMAGE|CYBER_SAFETY_RETRY_COUNT)=' .env; docker compose ps --format '{{.Service}} {{.Image}}'; docker inspect -f '{{.Image}}' open-kritt-engine; } > $S/deployment-before.txt
cat $S/deployment-before.txt
curl -s $API/model-catalog | MODEL=$MODEL python3 -c '
import json,sys,os
m=[m for p in json.load(sys.stdin)["providers"] if p["provider"]=="openrouter" for m in p["models"] if m["id"]==os.environ["MODEL"]]
assert m, "model not in openrouter catalog"; print("catalog", m[0]["id"])'
curl -s $API/settings > $S/settings-before.json
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' --data @$OUT/runtime-settings.json > $S/settings-applied.json
python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["settings"]; print({k:d[k]["value"] for k in ("workerCount","maxConcurrentScans","maxWorkersPerScan","retryCount","cyberSafetyRetryCount","harnessTimeoutSeconds")})' $S/settings-applied.json
systemctl is-active --quiet okbench-monitor || systemd-run --unit okbench-monitor --description "OpenKritt benchmark monitor" /usr/local/sbin/okbench-monitor.sh
docker exec -i open-kritt-engine sh -c 'K=$(python3 -c "import json,os
p=os.getenv(\"OPEN_KRITT_PROVIDER_CREDENTIALS_PATH\",\"/credentials/providers.json\")
print((json.load(open(p)).get(\"credentials\") or {}).get(\"openrouter\",\"\").strip())"); curl -sS -m 20 -H "Authorization: Bearer $K" https://openrouter.ai/api/v1/key' \
 | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d.get("usage"))' > $S/key-usage-before.txt
echo "key usage before: $(cat $S/key-usage-before.txt)"
MODEL=$MODEL python3 - "$S" <<'PY'
import json, sys, os, urllib.request
S=sys.argv[1]; API="http://127.0.0.1:3002/api"
s3=json.load(urllib.request.urlopen(API+"/scans/3")); s3=s3.get("scan",s3)
cfg=s3["configuration"]
body={"workflowId":int(s3["workflowId"]),"postScriptId":s3["postScriptId"],"agentSkillIds":[],"launchPolicy":"queue",
 "repo_kind":s3["repoKind"],"repo_full":s3["repoFull"],"repo_scope":s3["repoScope"],"dependencies":[],
 "configuration":{"repeat_runs":cfg.get("repeat_runs",1),"post_script_ids":cfg["post_script_ids"]},
 "model":os.environ["MODEL"],"model_provider":"openrouter","harness":"claude-code","thinking_effort":"high",
 "post_processing_thinking_effort":cfg.get("post_processing_thinking_effort","high"),
 "severity_ranker":s3["severityRanker"],"jobLimit":300,"extra":s3.get("extra") or {}}
assert s3["severityRanker"] and s3["thinkingEffort"]=="high" and not cfg.get("agent_skill_ids")
json.dump(body,open(S+"/scan.json","w"),indent=1)
PY
date -u +%FT%TZ > $S/started-at.txt
curl -s -X POST $API/scans -H 'Content-Type: application/json' --data @$S/scan.json > $S/scan-created.json
SID=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("scan",d); print(d.get("id"))' $S/scan-created.json)
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("scan",d); print("scan", d.get("id"), d.get("status"), d.get("model"), d.get("modelProvider"), d.get("harness"), d.get("thinkingEffort"), d.get("jobLimit"), d.get("repoFull"), d.get("errors") or "")' $S/scan-created.json
echo $SID > $S/scan-id
nohup /var/log/okbench/glm/glm-guard.sh $SID $CAP $MODEL >/dev/null 2>&1 &
echo "guard started cap=$CAP"
