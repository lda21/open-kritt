#!/bin/bash
# Usage: export-compact.sh <scan-id>  -> one TSV line per canonical finding (workstation scoring input)
PSQL() { docker exec -i open-kritt-db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U $POSTGRES_USER -d $POSTGRES_DB -At' ; }
echo "select coalesce(json_agg(json_build_object('vid',id,'rank',bounty_rank,'impact',bounty_rank_impact_level,'a',json_answer,'r',bounty_rank_response) order by bounty_rank nulls last, id),'[]') from workflows.vulnerabilities where scan_id=$1 and dedupe_is_canonical is true;" | PSQL | python3 -c '
import json,sys,re
def c(x,n): x=re.sub(r"\s+"," ",str(x or "")).replace("\t"," "); return x if len(x)<=n else x[:n-1]+"~"
rows=json.load(sys.stdin)
print("vid\trank\timpact\tclass\tcwe\tfile\tline\tconfidence\tverify\texpl\ttitle\tsummary")
for r in rows:
    a=r["a"] if isinstance(r["a"],dict) else json.loads(r["a"] or "{}")
    rr=r["r"] if isinstance(r["r"],dict) else (json.loads(r["r"]) if r["r"] else {})
    v=a.get("verification_needed"); v="Y" if v else "N"
    print("\t".join(map(str,[r["vid"],r["rank"],r["impact"],a.get("finding_class"),c(a.get("cwe"),18),c(a.get("file_path"),40),a.get("line"),a.get("confidence"),v,(rr or {}).get("exploitability"),c(a.get("title"),90),c(a.get("summary"),170)])))'

