#!/bin/sh
# Verify the OpenRouter key, routing and privacy settings, and GLM 5.4 capabilities.
# Run on the instance as: sudo docker exec -i open-kritt-engine sh -s < openrouter-verify.sh
# The key is read from the container environment and is never printed. Output is
# reduced to selected non-secret fields.
set -eu
if [ -z "${OPENROUTER_API_KEY:-}" ]; then
  # Key managed in the open-kritt UI: read it from the engine's credential store.
  OPENROUTER_API_KEY=$(python3 -c 'import json,os
p=os.getenv("OPEN_KRITT_PROVIDER_CREDENTIALS_PATH","/credentials/providers.json")
print((json.load(open(p)).get("credentials") or {}).get("openrouter","").strip())' 2>/dev/null || true)
  SRC=managed
else
  SRC=env
fi
[ -n "${OPENROUTER_API_KEY:-}" ] || { echo "OPENROUTER_API_KEY: missing"; exit 2; }
echo "OPENROUTER_API_KEY: present (source $SRC, length ${#OPENROUTER_API_KEY})"
API=https://openrouter.ai/api/v1
H="Authorization: Bearer $OPENROUTER_API_KEY"

py() { python3 -c "$1"; }

echo "== key: limit and usage"
curl -sS -m 20 -H "$H" "$API/key" | py 'import json,sys
d=json.load(sys.stdin).get("data",{})
print({k:d.get(k) for k in ("label","limit","limit_remaining","limit_reset","usage","is_free_tier","include_byok_in_limit")})'

echo "== catalog visible to this key (GLM 5.4 entry)"
curl -sS -m 30 -H "$H" "$API/models/user" | py 'import json,sys
d=json.load(sys.stdin).get("data",[])
m=[x for x in d if x.get("id")=="z-ai/glm-5.4"]
print("models visible:",len(d),"| glm-5.4 visible:",bool(m))
if m: print({k:m[0].get(k) for k in ("id","context_length","pricing","supported_parameters")})'

echo "== endpoints for z-ai/glm-5.4 (Z.ai entry)"
curl -sS -m 30 "$API/models/z-ai/glm-5.4/endpoints" | py 'import json,sys
d=json.load(sys.stdin).get("data",{})
for e in d.get("endpoints",[]):
  if "z" in (e.get("provider_name","")+e.get("tag","")).lower()[:6]:
    print({k:e.get(k) for k in ("provider_name","tag","quantization","pricing","supported_parameters","status")})'

# One request that exercises tools, streaming, effort high and strict routing.
# The tool is a no-op echo; nothing is executed.
REQ='{"model":"z-ai/glm-5.4","stream":true,"reasoning":{"effort":"high"},
"usage":{"include":true},
"provider":{"only":["z-ai"],"allow_fallbacks":false,"zdr":true,"data_collection":"deny"},
"messages":[{"role":"user","content":"Call the echo tool once with text=ok."}],
"tools":[{"type":"function","function":{"name":"echo","description":"Echo text","parameters":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}}}],
"tool_choice":"required","max_tokens":2000}'
echo "== probe 1: streaming + tool call + effort high"
curl -sS -m 120 -N -H "$H" -H "Content-Type: application/json" "$API/chat/completions" -d "$REQ" | py 'import json,sys
chunks=0; tool=""; gen=None; prov=None; usage=None; reasoning=0; model=None
for line in sys.stdin:
  line=line.strip()
  if not line.startswith("data:") or line.endswith("[DONE]"): continue
  try: j=json.loads(line[5:])
  except Exception: continue
  if "error" in j: print("ERROR:", j["error"]); break
  chunks+=1; gen=j.get("id",gen); prov=j.get("provider",prov); model=j.get("model",model)
  for c in j.get("choices",[]):
    dl=c.get("delta",{})
    if dl.get("reasoning"): reasoning+=1
    for t in dl.get("tool_calls") or []:
      tool+=(t.get("function",{}).get("name") or "")+(t.get("function",{}).get("arguments") or "")
  usage=j.get("usage",usage)
print({"stream_chunks":chunks,"reasoning_chunks":reasoning,"tool_call":tool[:120],"model":model,"provider":prov,"generation_id":gen,"usage":usage})
open("/tmp/or_gen1","w").write(gen or "")'

REQ2='{"model":"z-ai/glm-5.4","reasoning":{"effort":"high"},"usage":{"include":true},
"provider":{"only":["z-ai"],"allow_fallbacks":false,"zdr":true,"data_collection":"deny","require_parameters":true},
"messages":[{"role":"user","content":"Return a JSON object with status=ok and n=2."}],
"response_format":{"type":"json_schema","json_schema":{"name":"probe","strict":true,"schema":{"type":"object","properties":{"status":{"type":"string"},"n":{"type":"integer"}},"required":["status","n"],"additionalProperties":false}}},
"max_tokens":2000}'
echo "== probe 2: structured output (json_schema, require_parameters)"
curl -sS -m 120 -H "$H" -H "Content-Type: application/json" "$API/chat/completions" -d "$REQ2" | py 'import json,sys
j=json.load(sys.stdin)
if "error" in j: print("ERROR:", j["error"]); sys.exit()
c=j["choices"][0]["message"].get("content")
try: parsed=json.loads(c); ok=set(parsed)=={"status","n"}
except Exception: parsed=None; ok=False
print({"schema_valid":ok,"content":str(c)[:120],"model":j.get("model"),"provider":j.get("provider"),"generation_id":j.get("id"),"usage":j.get("usage")})
open("/tmp/or_gen2","w").write(j.get("id",""))'

echo "== negative test: a provider other than Z.ai must be refused by account policy"
curl -sS -m 60 -H "$H" -H "Content-Type: application/json" "$API/chat/completions" \
 -d '{"model":"z-ai/glm-5.4","provider":{"order":["deepinfra","together","baseten"],"allow_fallbacks":true},"messages":[{"role":"user","content":"ok"}],"max_tokens":5}' \
 | py 'import json,sys
j=json.load(sys.stdin); print({"error":j.get("error",{}).get("message","")[:200]} if "error" in j else {"UNEXPECTED_SUCCESS_provider":j.get("provider")})'

echo "== negative test: a non-GLM model (Claude Code auxiliary-call path) must be refused"
curl -sS -m 60 -H "$H" -H "Content-Type: application/json" "$API/chat/completions" \
 -d '{"model":"anthropic/claude-haiku-4.5","messages":[{"role":"user","content":"ok"}],"max_tokens":5}' \
 | py 'import json,sys
j=json.load(sys.stdin); print({"error":j.get("error",{}).get("message","")[:200]} if "error" in j else {"UNEXPECTED_SUCCESS_provider":j.get("provider")})'

echo "== generation records (actual provider, tokens, cost)"
sleep 3
for f in /tmp/or_gen1 /tmp/or_gen2; do
  g=$(cat $f 2>/dev/null || true); [ -n "$g" ] || continue
  curl -sS -m 20 -H "$H" "$API/generation?id=$g" | py 'import json,sys
d=json.load(sys.stdin).get("data",{})
print({k:d.get(k) for k in ("model","provider_name","streamed","tokens_prompt","tokens_completion","native_tokens_prompt","native_tokens_completion","native_tokens_reasoning","native_tokens_cached","total_cost","is_byok","finish_reason")})'
done
rm -f /tmp/or_gen1 /tmp/or_gen2
echo "== key usage after probes"
curl -sS -m 20 -H "$H" "$API/key" | py 'import json,sys
d=json.load(sys.stdin).get("data",{}); print({k:d.get(k) for k in ("limit","limit_remaining","usage")})'
