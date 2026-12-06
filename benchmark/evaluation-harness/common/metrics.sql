-- Usage: psql -v scan=<id> -f metrics.sql   (read-only)
\set QUIET on
\pset footer off
CREATE TEMP VIEW j AS
SELECT *, COALESCE(NULLIF(regexp_replace(token_count_input::text,'[^0-9.]','','g'),'')::numeric,0) AS tin,
          COALESCE(NULLIF(regexp_replace(token_count_cached_input::text,'[^0-9.]','','g'),'')::numeric,0) AS tcache,
          COALESCE(NULLIF(regexp_replace(token_count_output::text,'[^0-9.]','','g'),'')::numeric,0) AS tout,
          COALESCE(NULLIF(regexp_replace(token_count_reasoning_output::text,'[^0-9.]','','g'),'')::numeric,0) AS treason
FROM workflows.step_metadata WHERE scan_id = :scan;

\echo '== scan'
SELECT id, model, model_provider, thinking_effort, status, job_limit, jobs_started, inserted_at, updated_at, reasoning FROM public.scans WHERE id = :scan;
\echo '== wall clock (first job start -> last job end) and summed model time'
SELECT min(run_started_at) AS first_start,
       max(run_started_at + make_interval(secs => run_time_ms/1000.0)) AS last_end,
       max(run_started_at + make_interval(secs => run_time_ms/1000.0)) - min(run_started_at) AS wall,
       round(sum(run_time_ms)/60000.0,1) AS model_minutes_summed
FROM j WHERE run_started_at IS NOT NULL;
\echo '== jobs by stage'
SELECT COALESCE(kind,'?') kind, COALESCE(phase,'?') phase, status, count(*) jobs, sum(CASE WHEN stub THEN 1 ELSE 0 END) stubs,
       round(avg(run_time_ms)/1000) avg_s, round(percentile_cont(0.95) WITHIN GROUP (ORDER BY run_time_ms)::numeric/1000) p95_s,
       sum(tin) input_tok, sum(tcache) cached_tok, sum(tout) output_tok, sum(treason) reasoning_tok
FROM j GROUP BY 1,2,3 ORDER BY 1,2,3;
\echo '== totals'
SELECT count(*) jobs, sum(tin) input_tok, sum(tcache) cached_tok, sum(tout) output_tok, sum(treason) reasoning_tok,
       sum(COALESCE(subagent_count,0)) subagents,
       round(sum(COALESCE((raw_token_usage->>'total_cost_usd')::numeric,0)),2) claude_api_equiv_usd
FROM j;
\echo '== failures (timeouts, refusals, cyber-safety blocks, schema errors)'
SELECT left(regexp_replace(error,'\s+',' ','g'),140) error, count(*) FROM j WHERE error IS NOT NULL AND error <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 15;
\echo '== canonical findings'
SELECT v.id, v.rank, v.bounty_rank_impact_level sev, v.json_answer->>'vulnerability_type' type,
       v.json_answer->>'file_path' file, v.json_answer->>'line' line, (v.json_answer->>'exploitable') exploitable,
       left(v.json_answer->>'summary',110) summary, v.post_script_answer->>'_chip_ease_of_exploitability' ease
FROM workflows.vulnerabilities v
WHERE v.scan_id = :scan AND COALESCE(v.stub,false) = false AND COALESCE(v.dedupe_is_canonical,true)
ORDER BY v.rank NULLS LAST, v.id;
\echo '== raw (pre-dedupe) finding count'
SELECT count(*) FILTER (WHERE NOT COALESCE(stub,false)) findings_raw, count(*) FILTER (WHERE stub) stubs FROM workflows.vulnerabilities WHERE scan_id = :scan;
