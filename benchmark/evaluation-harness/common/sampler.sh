#!/bin/bash
# Temporary benchmark sampler (started with systemd-run; stopped and removed after the benchmark).
OUT=/var/log/okbench; mkdir -p $OUT; i=0
echo "ts,load1,mem_used_mb,mem_avail_mb,swap_used_mb,disk_used_pct,running_containers" > $OUT/host.csv
echo "ts,name,cpu_pct,mem_usage,mem_pct,pids" > $OUT/containers.csv
while true; do
  ts=$(date -u +%FT%TZ)
  read l1 _ < /proc/loadavg
  m=$(free -m | awk '/Mem:/{print $3","$7} /Swap:/{s=$3} END{print s}' | paste -sd,)
  echo "$ts,$l1,$m,$(df --output=pcent / | tail -1 | tr -dc 0-9),$(docker ps -q | wc -l)" >> $OUT/host.csv
  docker stats --no-stream --format "$ts,{{.Name}},{{.CPUPerc}},{{.MemUsage}},{{.MemPerc}},{{.PIDs}}" >> $OUT/containers.csv
  if (( i % 10 == 0 )); then
    curl -s http://127.0.0.1:3002/api/accounts | jq -c --arg ts "$ts" '{ts:$ts, usage:[.providers[] | select(.configured) | {id, accounts:[.accounts[] | {plan, primary:.usage.primary, secondary:.usage.secondary}]}]}' >> $OUT/subscription.jsonl
  fi
  i=$((i+1)); sleep 30
done
