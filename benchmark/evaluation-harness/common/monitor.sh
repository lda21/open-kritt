#!/bin/bash
# Benchmark monitor (read-only with respect to OpenKritt). Started with systemd-run; stopped after the benchmark.
# - every 10 s: archive Codex session files (model identity evidence) from active job homes
# - every 30 s: host and per-container resource usage
# - every 5 min: subscription usage, scan status
OUT=/var/log/okbench; ROLL=$OUT/codex-rollouts; mkdir -p $ROLL; chmod 700 $OUT
JOBS=/opt/open-kritt/.data/engine/jobs
[ -f $OUT/host.csv ] || echo "ts,load1,mem_used_mb,mem_avail_mb,swap_used_mb,disk_used_pct,running_containers" > $OUT/host.csv
[ -f $OUT/containers.csv ] || echo "ts,name,cpu_pct,mem_usage,mem_pct,pids" > $OUT/containers.csv
i=0
while true; do
  ts=$(date -u +%FT%TZ)
  # Codex rollouts: copy each session file, keeping the latest version, under metadata-<id>/
  find $JOBS -path '*/sessions/*' -name '*.jsonl' 2>/dev/null | while read -r f; do
    rel=${f#$JOBS/}; job=${rel%%/*}; mkdir -p "$ROLL/$job"; cp -u "$f" "$ROLL/$job/" 2>/dev/null
  done
  if (( i % 3 == 0 )); then
    read l1 _ < /proc/loadavg
    m=$(free -m | awk '/Mem:/{u=$3; a=$7} /Swap:/{s=$3} END{print u","a","s}')
    echo "$ts,$l1,$m,$(df --output=pcent / | tail -1 | tr -dc 0-9),$(docker ps -q | wc -l)" >> $OUT/host.csv
    docker stats --no-stream --format "$ts,{{.Name}},{{.CPUPerc}},{{.MemUsage}},{{.MemPerc}},{{.PIDs}}" >> $OUT/containers.csv
  fi
  if (( i % 30 == 0 )); then
    curl -s http://127.0.0.1:3002/api/accounts | TS=$ts python3 -c '
import json,os,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
out=[]
for p in d.get("providers",[]):
    if p.get("configured"):
        out.append({"id":p.get("id"),"accounts":[{"plan":a.get("plan"),"status":a.get("status"),"rateLimits":a.get("rateLimits")} for a in p.get("accounts",[])]})
print(json.dumps({"ts":os.environ["TS"],"usage":out}))' >> $OUT/subscription.jsonl
    curl -s 'http://127.0.0.1:3002/api/scans?limit=10' | TS=$ts python3 -c '
import json,os,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
d=d.get("scans",d) if isinstance(d,dict) else d
print(json.dumps({"ts":os.environ["TS"],"scans":[{k:s.get(k) for k in ("id","status","model","progressLabel","findings")} for s in d]}))' >> $OUT/scans.jsonl
  fi
  i=$((i+1)); sleep 10
done
