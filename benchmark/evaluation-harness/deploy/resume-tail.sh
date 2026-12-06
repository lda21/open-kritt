CAP=$1; AID=$2
U=$(usage) || { log "assessment $AID: cannot read key usage; not resuming"; exit 2; }; echo "$U" > $OUT/key-usage-resume-before.txt
python3 -c "import sys; sys.exit(0 if $U + 1.0 < $CAP else 1)" || { log "assessment $AID: usage $U too close to cap $CAP; not resuming"; exit 0; }
ST=$(curl -s -X PATCH $API/assessments/$AID -H 'Content-Type: application/json' -d '{"status":"pending"}' | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("assessment",d); print(d.get("status"))')
log "assessment $AID resumed -> $ST (usage $U, cap $CAP)"
