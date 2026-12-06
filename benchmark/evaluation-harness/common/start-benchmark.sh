#!/bin/bash
# Starts the DVNA benchmark: Claude Mythos 5.2 (high) first, then GPT-6.2 Astra (high), run sequentially.
# Inputs, placed in /var/log/okbench/ beforehand: claude-scan.json, codex-scan.json, runtime-settings.json, monitor.sh, identity.py
set -eu
OUT=/var/log/okbench; API=http://127.0.0.1:3002/api
cd $OUT
test -d /opt/open-kritt/local_repos/dvna-bench || { echo "dvna-bench missing"; exit 1; }
ACTIVE=$(curl -s "$API/scans?limit=50" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("scans",d) if isinstance(d,dict) else d; print(sum(s["status"] in ("queued","running","rate_limited","pending") for s in d))')
[ "$ACTIVE" = 0 ] || { echo "active scans exist: $ACTIVE"; exit 1; }
curl -s $API/settings > settings-before.json
curl -s -X PATCH $API/settings -H 'Content-Type: application/json' --data @runtime-settings.json > settings-applied.json
echo "settings: $(cat settings-applied.json)"
install -m 700 monitor.sh /usr/local/sbin/okbench-monitor.sh
install -m 700 identity.py /usr/local/sbin/okbench-identity.py
systemctl is-active --quiet okbench-monitor || systemd-run --unit okbench-monitor --description "OpenKritt benchmark monitor" /usr/local/sbin/okbench-monitor.sh
curl -s $API/accounts | python3 -c '
import json,sys
d=json.load(sys.stdin)
print(json.dumps([{"id":p.get("id"),"accounts":[{"plan":a.get("plan"),"usage":a.get("usage")} for a in p.get("accounts",[])]} for p in d.get("providers",[]) if p.get("configured")]))' > subscription-before.json
date -u +%FT%TZ > started-at.txt
for s in claude codex; do
  curl -s -X POST $API/scans -H 'Content-Type: application/json' --data @$s-scan.json > $s-scan-created.json
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(sys.argv[2], "scan id", d.get("id"), d.get("status"), d.get("model"), d.get("thinkingEffort"), d.get("errors") or "")' $s-scan-created.json $s
done
