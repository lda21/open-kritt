#!/bin/bash
# Starts the GPT-6 Sol (Daybreak Blue) DVNA benchmark with scan 3's configuration.
# Read-only w.r.t. the deployment: only runtime settings (same values as scan 3) and one new scan.
set -eu
OUT=/var/log/okbench; API=http://127.0.0.1:3002/api; S=$OUT/sol; mkdir -p $S; chmod 700 $OUT $S
cd /opt/open-kritt
ACTIVE=$(curl -s "$API/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending") for s in d))')
[ "$ACTIVE" = 0 ] || { echo "active scans exist: $ACTIVE"; exit 1; }
# Snapshot identity (dvna-bench is a plain directory snapshot)
( cd local_repos/dvna-bench && find . -type f -not -path './.git/*' -print0 | sort -z | xargs -0 sha256sum ) > $S/dvna-manifest.txt
echo "dvna files=$(wc -l < $S/dvna-manifest.txt) tree_sha256=$(sha256sum $S/dvna-manifest.txt | cut -c1-64) newest=$(find local_repos/dvna-bench -type f -printf '%TY-%Tm-%TdT%TH:%TM\n' | sort | tail -1)" | tee $S/dvna-snapshot.txt
# Deployment identity (must not change during the run)
{ echo "git=$(sudo -u kritt git rev-parse HEAD) branch=$(sudo -u kritt git rev-parse --abbrev-ref HEAD)"; grep -E '^ENGINE_(SCAN_RUNNER_IMAGE|CODEX_ACCESS_PROGRAMS|CYBER_SAFETY_RETRY_COUNT)=' .env; docker compose ps --format '{{.Service}} {{.Image}}'; docker inspect -f '{{.Image}}' open-kritt-engine; } > $S/deployment-before.txt
cat $S/deployment-before.txt
# Catalog must list daybreak_blue for gpt-6-sol
curl -s $API/model-catalog | python3 -c '
import json,sys
for p in json.load(sys.stdin)["providers"]:
    if p["provider"]=="codex":
        m=[m for m in p["models"] if m["id"]=="gpt-6-sol"]
        assert m and "daybreak_blue" in (m[0].get("accessPrograms") or []), "daybreak_blue not listed"
        print("catalog gpt-6-sol", m[0]["accessPrograms"])'
curl -s $API/settings > $S/settings-before.json
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' --data @$OUT/runtime-settings.json > $S/settings-applied.json
python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["settings"]; print({k:d[k]["value"] for k in ("workerCount","maxConcurrentScans","maxWorkersPerScan","retryCount","cyberSafetyRetryCount","harnessTimeoutSeconds","codexMaxSubagentsPerSession")})' $S/settings-applied.json
install -m 700 $OUT/identity.py /usr/local/sbin/okbench-identity.py
systemctl is-active --quiet okbench-monitor || systemd-run --unit okbench-monitor --description "OpenKritt benchmark monitor" /usr/local/sbin/okbench-monitor.sh
curl -s $API/accounts | python3 -c '
import json,sys
d=json.load(sys.stdin)
print(json.dumps([{"id":p.get("id"),"accounts":[{"plan":a.get("plan"),"status":a.get("status"),"rateLimits":a.get("rateLimits")} for a in p.get("accounts",[])]} for p in d.get("providers",[]) if p.get("configured")]))' > $S/subscription-before.json
# Scan payload: scan 3's configuration, model switched to gpt-6-sol + Daybreak Blue
python3 - "$S" <<'PY'
import json, sys, urllib.request
S=sys.argv[1]; API="http://127.0.0.1:3002/api"
s3=json.load(urllib.request.urlopen(API+"/scans/3")); s3=s3.get("scan",s3)
cfg=s3["configuration"]
body={"workflowId":int(s3["workflowId"]),"postScriptId":s3["postScriptId"],"agentSkillIds":[],"launchPolicy":"queue",
 "repo_kind":s3["repoKind"],"repo_full":s3["repoFull"],"repo_scope":s3["repoScope"],"dependencies":[],
 "configuration":{"repeat_runs":cfg.get("repeat_runs",1),"post_script_ids":cfg["post_script_ids"]},
 "model":"gpt-6-sol","model_provider":"codex","harness":"codex","thinking_effort":"high",
 "post_processing_thinking_effort":cfg.get("post_processing_thinking_effort","high"),
 "severity_ranker":s3["severityRanker"],"jobLimit":300,"extra":s3.get("extra") or {},
 "codex_access_program":"daybreak_blue"}
assert s3["severityRanker"] and s3["thinkingEffort"]=="high" and not cfg.get("agent_skill_ids")
json.dump(body,open(S+"/sol-scan.json","w"),indent=1)
PY
date -u +%FT%TZ > $S/started-at.txt
curl -s -X POST $API/scans -H 'Content-Type: application/json' --data @$S/sol-scan.json > $S/sol-scan-created.json
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("scan",d); print("scan", d.get("id"), d.get("status"), d.get("model"), d.get("thinkingEffort"), d.get("codexAccessProgram"), d.get("jobLimit"), d.get("repoFull"), d.get("errors") or "")' $S/sol-scan-created.json
