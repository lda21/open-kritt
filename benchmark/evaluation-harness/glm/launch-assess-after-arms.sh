#!/bin/bash
# Waits for the arm supervisor to finish, then starts the portfolio assessment only if every arm completed.
set -u
D=/var/log/okbench/sc
while systemctl is-active --quiet okbench-sc-arms3; do sleep 20; done
sleep 10
if ! tail -3 $D/supervisor.log | grep -q "all arms done"; then echo "$(date -u +%FT%TZ) assessment not started: supervisor did not finish all arms" >> $D/supervisor.log; exit 1; fi
ACTIVE=$(curl -s "http://127.0.0.1:3002/api/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending","paused","post_processing","prewarming_cache") for s in d))')
[ "$ACTIVE" = 0 ] || { echo "$(date -u +%FT%TZ) assessment not started: $ACTIVE active scans" >> $D/supervisor.log; exit 1; }
exec /bin/bash $D/run-assessment.sh 39 8 11 12 13 14 15 16 17 18 19
