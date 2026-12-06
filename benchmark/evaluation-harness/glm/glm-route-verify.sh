#!/bin/sh
# Verify, per phase, that one OpenRouter model is served only by its designated
# provider under account-level ZDR / data-collection-deny / allowlist settings.
# Usage (on the instance):
#   docker exec -i -e MODEL=z-ai/glm-5.3 -e PROV=cloudflare -e OTHER=crusoe open-kritt-engine sh -s < glm-route-verify.sh
# Requests carry NO provider preferences, exactly like OpenKritt's Claude Code path,
# so they test the account policy rather than the request.
# The key is read from OpenKritt's managed credential store and never printed.
set -u
: "${MODEL:?}" "${PROV:?}" "${OTHER:?}"
K=$(python3 -c 'import json,os
p=os.getenv("OPEN_KRITT_PROVIDER_CREDENTIALS_PATH","/credentials/providers.json")
print((json.load(open(p)).get("credentials") or {}).get("openrouter","").strip())' 2>/dev/null)
[ -n "$K" ] || { echo "FAIL key missing"; exit 2; }
API=https://openrouter.ai/api/v1
H="Authorization: Bearer $K"
FAILS=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; FAILS=$((FAILS+1)); }
post() { curl -sS -m 180 -H "$H" -H "Content-Type: application/json" "$API/chat/completions" -d "$1"; }

echo "== phase: model=$MODEL designated=$PROV competitor=$OTHER  $(date -u +%FT%TZ)"
L=$(curl -sS -m 20 -H "$H" "$API/key" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d.get("limit"), d.get("usage"), d.get("limit_remaining"))')
echo "key limit/usage/remaining: $L"
set -- $L
python3 -c "import sys; sys.exit(0 if '$1' not in ('None','') and float('$1')<=40 else 1)" && pass "key limit <= \$40" || fail "key limit is $1 (must be <= 40)"

# 1. Streaming + tool call + reasoning effort high, no provider preferences.
R1='{"model":"'$MODEL'","stream":true,"reasoning":{"effort":"high"},"usage":{"include":true},
"messages":[{"role":"user","content":"Call the echo tool once with text=ok."}],
"tools":[{"type":"function","function":{"name":"echo","description":"Echo text","parameters":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}}}],
"tool_choice":"required","max_tokens":3000}'
O1=$(post "$R1" | python3 -c 'import json,sys
n=0; tool=""; gen=prov=model=usage=None; rs=0; err=None
for line in sys.stdin:
  line=line.strip()
  if not line.startswith("data:") or line.endswith("[DONE]"): continue
  try: j=json.loads(line[5:])
  except Exception: continue
  if "error" in j: err=j["error"]; break
  n+=1; gen=j.get("id",gen); prov=j.get("provider",prov); model=j.get("model",model); usage=j.get("usage",usage)
  for c in j.get("choices",[]):
    d=c.get("delta",{})
    if d.get("reasoning") or d.get("reasoning_details"): rs+=1
    for t in d.get("tool_calls") or []:
      f=t.get("function",{}); tool+=(f.get("name") or "")+(f.get("arguments") or "")
print(json.dumps({"err":err,"chunks":n,"reasoning_chunks":rs,"tool":tool[:100],"model":model,"provider":prov,"gen":gen,"usage":usage}))')
echo "probe1 $O1"
G1=$(printf "%s" "$O1" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("gen") or "")')
printf "%s" "$O1" | python3 -c 'import json,sys
d=json.load(sys.stdin); ok=not d["err"] and d["chunks"]>1 and "echo" in d["tool"]
sys.exit(0 if ok else 1)' && pass "streaming + tool call" || fail "streaming/tool probe"

# 2. Structured output (json_schema), no provider preferences.
R2='{"model":"'$MODEL'","reasoning":{"effort":"high"},"usage":{"include":true},
"messages":[{"role":"user","content":"Return a JSON object with status=ok and n=2."}],
"response_format":{"type":"json_schema","json_schema":{"name":"probe","strict":true,"schema":{"type":"object","properties":{"status":{"type":"string"},"n":{"type":"integer"}},"required":["status","n"],"additionalProperties":false}}},
"max_tokens":3000}'
O2=$(post "$R2" | python3 -c 'import json,sys
j=json.load(sys.stdin)
if "error" in j: print(json.dumps({"err":j["error"]})); sys.exit()
c=j["choices"][0]["message"].get("content") or ""
try: p=json.loads(c); ok=p.get("status")=="ok" and p.get("n")==2
except Exception: ok=False
print(json.dumps({"err":None,"schema_ok":ok,"content":c[:80],"model":j.get("model"),"provider":j.get("provider"),"gen":j.get("id"),"usage":j.get("usage")}))')
echo "probe2 $O2"
G2=$(printf "%s" "$O2" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("gen") or "")')
printf "%s" "$O2" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("schema_ok") else 1)' && pass "structured output" || fail "structured output"
RT=$(for O in "$O1" "$O2"; do printf "%s" "$O" | python3 -c 'import json,sys
d=json.load(sys.stdin); u=d.get("usage") or {}; print((u.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0)'; done | python3 -c 'import sys; print(sum(int(x) for x in sys.stdin.read().split()))')
echo "reasoning tokens across probes: $RT"
[ "${RT:-0}" -gt 0 ] && pass "reasoning (effort high) produced reasoning tokens" || fail "no reasoning tokens"

# 3. Generation records: the provider that actually served each probe.
sleep 5
for G in $G1 $G2; do
  [ -n "$G" ] || continue
  for try in 1 2 3 4 5 6; do
  GR=$(curl -sS -m 20 -H "$H" "$API/generation?id=$G" | python3 -c 'import json,sys
d=json.load(sys.stdin).get("data",{})
print(json.dumps({k:d.get(k) for k in ("model","provider_name","streamed","native_tokens_prompt","native_tokens_completion","native_tokens_reasoning","native_tokens_cached","total_cost","finish_reason")}))')
  printf "%s" "$GR" | grep -q '"provider_name": null' || break; sleep 5; done
  echo "generation $GR"
  printf "%s" "$GR" | PROV="$PROV" python3 -c 'import json,os,sys
d=json.load(sys.stdin); sys.exit(0 if os.environ["PROV"] in (d.get("provider_name") or "").lower().replace(" ","") else 1)' \
   && pass "served by $PROV" || fail "generation not served by $PROV"
done

# 4. Negative tests: account policy must refuse these.
neg() { # $1 label, $2 body
  O=$(post "$2" | python3 -c 'import json,sys
j=json.load(sys.stdin); print(json.dumps({"error":j["error"].get("message","")[:160]} if "error" in j else {"served_by":j.get("provider")}))')
  echo "$1 $O"
  printf "%s" "$O" | PROV="$PROV" python3 -c 'import json,os,sys
d=json.load(sys.stdin); s=(d.get("served_by") or "").lower().replace(" ","")
sys.exit(0 if "error" in d or os.environ["PROV"] in s else 1)' && pass "not served by another provider: $1" || fail "served by another provider: $1"
}
neg "same model via competitor $OTHER" '{"model":"'$MODEL'","provider":{"order":["'$OTHER'"],"allow_fallbacks":true},"messages":[{"role":"user","content":"ok"}],"max_tokens":5}'
neg "same model via Z.ai (non-ZDR)" '{"model":"'$MODEL'","provider":{"order":["z-ai"],"allow_fallbacks":true},"messages":[{"role":"user","content":"ok"}],"max_tokens":5}'
neg "non-GLM model (Claude Code helper path)" '{"model":"anthropic/claude-haiku-4.5","messages":[{"role":"user","content":"ok"}],"max_tokens":5}'

# 5. Activity by provider, if this key may read it (informational).
curl -sS -m 20 -H "$H" "$API/activity" | python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception: print("activity: unavailable"); sys.exit()
if "error" in d: print("activity: not readable with this key:", d["error"].get("message","")[:100]); sys.exit()
rows=d.get("data",[]); agg={}
for r in rows:
  k=(r.get("model"),r.get("provider_name")); a=agg.setdefault(k,[0,0.0]); a[0]+=r.get("requests",0); a[1]+=r.get("usage",0.0)
for k,v in agg.items(): print("activity",k,"requests",v[0],"usd",round(v[1],6))'

echo "key after: $(curl -sS -m 20 -H "$H" "$API/key" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d.get("limit"), d.get("usage"), d.get("limit_remaining"))')"
echo "RESULT failures=$FAILS"
[ "$FAILS" -eq 0 ]
