"""SELECT statements over the open-kritt schema (database/init/*.sql).

Tables used: public.scans, public.security_assessments, public.steps,
workflows.step_metadata (kind='step' rows are workflow jobs; post-processing
is mirrored there but counted from workflows.post_process_metadata),
workflows.post_process_metadata, workflows.assessment_jobs (run_time_ms,
started_at, finished_at, attempts, rate_limit_deferrals),
workflows.step_results, workflows.vulnerabilities,
workflows.job_audit_events (attempt outcomes incl. rate_limited / blocked)
and pg_stat_activity. No query selects prompt, output or source content:
JSON values are only type-checked.
"""

from __future__ import annotations

import re
from typing import Iterable

TERMINAL_STEP_STATUSES = ("completed", "failed", "interrupted", "stopped")
TERMINAL_ASSESSMENT_JOB_STATUSES = ("completed", "failed", "skipped")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?([+-]\d{2}(:?\d{2})?|Z)?$")


def id_array(ids: Iterable[int]) -> str:
    values = sorted({int(i) for i in ids})
    if not values:
        return "ARRAY[]::bigint[]"
    return "ARRAY[" + ",".join(str(v) for v in values) + "]::bigint[]"


def ts_literal(value: str) -> str:
    text = str(value).strip()
    if not _TS_RE.match(text):
        raise ValueError("not a timestamp")
    return f"'{text}'::timestamptz"


def db_overview() -> str:
    return """
SELECT now()::text AS db_now,
       current_setting('max_connections')::int AS max_connections,
       (SELECT coalesce(json_agg(x), '[]'::json) FROM (
            SELECT coalesce(nullif(application_name, ''), '(none)') AS app,
                   coalesce(state, '(none)') AS state,
                   count(*) AS n
            FROM pg_stat_activity
            WHERE backend_type = 'client backend'
            GROUP BY 1, 2) x) AS activity,
       (SELECT count(*) FROM pg_stat_activity) AS total_backends,
       (SELECT coalesce(max(id), 0) FROM workflows.job_audit_events) AS audit_max_id
"""


def item_state(scan_ids, assessment_ids) -> str:
    return f"""
SELECT 'scan'::text AS item_type, s.id::bigint AS item_id, s.status::text AS status,
       (SELECT count(*) FROM workflows.step_metadata m
         WHERE m.scan_id = s.id AND m.status = 'running' AND coalesce(m.kind, 'step') = 'step')::bigint AS running_steps,
       (SELECT count(*) FROM workflows.post_process_metadata p
         WHERE p.scan_id = s.id AND p.status = 'running')::bigint AS running_post,
       NULL::bigint AS pending_ready,
       NULL::bigint AS pending_total,
       NULL::text AS oldest_ready_at,
       (s.reasoning->>'code')::text AS reason,
       coalesce(nullif(s.reasoning->>'retry_count', ''), '0')::text AS deferrals,
       s.jobs_started::bigint AS jobs_started,
       s.job_limit::bigint AS job_limit
FROM public.scans s
WHERE s.id = ANY({id_array(scan_ids)})
UNION ALL
SELECT 'assessment'::text, a.id::bigint, a.status::text,
       (count(j.id) FILTER (WHERE j.status = 'running'))::bigint,
       0::bigint,
       (count(j.id) FILTER (WHERE j.status = 'pending' AND j.available_at <= now()))::bigint,
       (count(j.id) FILTER (WHERE j.status = 'pending'))::bigint,
       (min(j.available_at) FILTER (WHERE j.status = 'pending' AND j.available_at <= now()))::text,
       a.stage::text,
       coalesce(sum(j.rate_limit_deferrals), 0)::text,
       NULL::bigint, NULL::bigint
FROM public.security_assessments a
LEFT JOIN workflows.assessment_jobs j ON j.assessment_id = a.id AND j.kind <> 'plan'
WHERE a.id = ANY({id_array(assessment_ids)})
GROUP BY a.id, a.status, a.stage
"""


def finished_jobs(scan_ids, assessment_ids, since: str) -> str:
    since_sql = ts_literal(since)
    step_statuses = ",".join(f"'{s}'" for s in TERMINAL_STEP_STATUSES)
    job_statuses = ",".join(f"'{s}'" for s in TERMINAL_ASSESSMENT_JOB_STATUSES)
    return f"""
SELECT 'step'::text AS job_table, m.id::bigint AS id, 'scan'::text AS item_type, m.scan_id::bigint AS item_id,
       m.status::text AS status, m.run_time_ms::float8 AS run_time_ms,
       m.run_started_at::text AS started_at, m.updated_at::text AS finished_at,
       NULL::text AS available_at, NULL::int AS attempts, m.step_id::text AS detail
FROM workflows.step_metadata m
WHERE coalesce(m.kind, 'step') = 'step' AND m.scan_id = ANY({id_array(scan_ids)})
  AND m.status IN ({step_statuses}) AND m.updated_at > {since_sql}
UNION ALL
SELECT 'post_process', p.id, 'scan', p.scan_id, p.status, p.run_time_ms::float8,
       p.run_started_at::text, p.updated_at::text, NULL, NULL, p.kind::text
FROM workflows.post_process_metadata p
WHERE p.scan_id = ANY({id_array(scan_ids)})
  AND p.status IN ({step_statuses}) AND p.updated_at > {since_sql}
UNION ALL
SELECT 'assessment_job', j.id, 'assessment', j.assessment_id, j.status, j.run_time_ms::float8,
       j.started_at::text, coalesce(j.finished_at, j.updated_at)::text, j.available_at::text, j.attempts, j.stage::text
FROM workflows.assessment_jobs j
WHERE j.kind <> 'plan' AND j.assessment_id = ANY({id_array(assessment_ids)})
  AND j.status IN ({job_statuses}) AND coalesce(j.finished_at, j.updated_at) > {since_sql}
"""


def audit_events(scan_ids, assessment_ids, after_id: int, limit: int = 5000) -> str:
    return f"""
SELECT e.id::bigint AS id, e.created_at::text AS created_at, e.scan_id::bigint AS scan_id,
       e.assessment_id::bigint AS assessment_id, e.job_kind::text AS job_kind, e.job_id::bigint AS job_id,
       e.attempt AS attempt, e.event::text AS event,
       (e.payload->>'outcome')::text AS outcome, (e.payload->>'error_code')::text AS error_code,
       (e.payload->>'status')::text AS status,
       (e.payload->'tool_use'->>'refusal_detected')::text AS refusal_detected
FROM workflows.job_audit_events e
WHERE e.id > {int(after_id)}
  AND (e.scan_id = ANY({id_array(scan_ids)}) OR e.assessment_id = ANY({id_array(assessment_ids)}))
ORDER BY e.id
LIMIT {int(limit)}
"""


def runner_context(step_ids, post_ids, assessment_job_ids) -> str:
    return f"""
SELECT 'step'::text AS kind, m.id::bigint AS id, 'scan'::text AS item_type, m.scan_id::bigint AS item_id,
       coalesce(st.name, 'step ' || m.step_id::text)::text AS detail, st.depth AS depth, m.status::text AS status
FROM workflows.step_metadata m LEFT JOIN public.steps st ON st.id = m.step_id
WHERE m.id = ANY({id_array(step_ids)})
UNION ALL
SELECT 'post_process', p.id, 'scan', p.scan_id, p.kind::text, NULL::int, p.status
FROM workflows.post_process_metadata p WHERE p.id = ANY({id_array(post_ids)})
UNION ALL
SELECT 'assessment_job', j.id, 'assessment', j.assessment_id, j.stage::text, NULL::int, j.status
FROM workflows.assessment_jobs j WHERE j.id = ANY({id_array(assessment_job_ids)})
"""


# -- integrity -----------------------------------------------------------------------


def integrity_items(scan_ids, assessment_ids) -> str:
    return f"""
SELECT 'scan'::text AS item_type, id::bigint AS item_id, status::text AS status,
       jobs_started::bigint AS jobs_started, job_limit::bigint AS job_limit
FROM public.scans WHERE id = ANY({id_array(scan_ids)})
UNION ALL
SELECT 'assessment', id, status, NULL, NULL
FROM public.security_assessments WHERE id = ANY({id_array(assessment_ids)})
"""


def integrity_step_jobs(scan_ids) -> str:
    return f"""
SELECT m.id::bigint AS id, m.scan_id::bigint AS scan_id,
       concat_ws(':', m.step_id, coalesce(m.prev_id, 0), coalesce(m.prev_table, ''), coalesce(m.repeat_run, 1)) AS unit_key,
       m.status::text AS status, m.inserted_at::text AS started_at, m.updated_at::text AS updated_at
FROM workflows.step_metadata m
WHERE coalesce(m.kind, 'step') = 'step' AND m.scan_id = ANY({id_array(scan_ids)})
ORDER BY m.id
"""


def integrity_post_jobs(scan_ids) -> str:
    return f"""
SELECT p.id::bigint AS id, p.scan_id::bigint AS scan_id,
       CASE WHEN p.kind IN ('post_script', 'supplemental_post_script')
            THEN concat_ws(':', p.kind, coalesce(p.vulnerability_id, 0), coalesce(p.post_script_id, 0))
            ELSE concat_ws(':', p.kind, coalesce(p.batch_index, -1)) END AS unit_key,
       p.status::text AS status, p.inserted_at::text AS started_at, p.updated_at::text AS updated_at,
       (p.status = 'completed' AND (p.output_json IS NULL OR jsonb_typeof(p.output_json::jsonb) NOT IN ('object', 'array')))
           AS invalid_output
FROM workflows.post_process_metadata p
WHERE p.scan_id = ANY({id_array(scan_ids)})
ORDER BY p.id
"""


def integrity_step_results(scan_ids) -> str:
    return f"""
SELECT r.scan_id::bigint AS scan_id,
       concat_ws(':', r.step_id, coalesce(r.prev_id, 0), coalesce(r.prev_table, ''), coalesce(r.repeat_run, 1)) AS unit_key,
       count(*)::bigint AS result_rows,
       count(DISTINCT r.inserted_at)::bigint AS result_writes,
       (count(*) FILTER (WHERE r.json_answer IS NULL OR jsonb_typeof(r.json_answer::jsonb) <> 'object'))::bigint AS invalid_rows
FROM workflows.step_results r
WHERE r.scan_id = ANY({id_array(scan_ids)})
GROUP BY 1, 2
"""


def integrity_vulnerabilities(scan_ids) -> str:
    return f"""
SELECT v.scan_id::bigint AS scan_id, v.scan_metadata_id::bigint AS metadata_id,
       count(*)::bigint AS result_rows,
       count(DISTINCT v.inserted_at)::bigint AS result_writes,
       (count(*) FILTER (WHERE v.json_answer IS NULL OR jsonb_typeof(v.json_answer::jsonb) <> 'object'))::bigint AS invalid_rows
FROM workflows.vulnerabilities v
WHERE v.scan_id = ANY({id_array(scan_ids)})
GROUP BY 1, 2
"""


def integrity_assessment_jobs(assessment_ids) -> str:
    return f"""
SELECT j.id::bigint AS id, j.assessment_id::bigint AS assessment_id,
       concat_ws(':', j.stage, j.target_key) AS unit_key, j.kind::text AS kind,
       j.status::text AS status, j.attempts AS attempts, j.rate_limit_deferrals AS rate_limit_deferrals,
       (j.status = 'completed' AND j.kind = 'model'
         AND (j.output_json IS NULL OR jsonb_typeof(j.output_json::jsonb) NOT IN ('object', 'array'))) AS invalid_output
FROM workflows.assessment_jobs j
WHERE j.kind <> 'plan' AND j.assessment_id = ANY({id_array(assessment_ids)})
ORDER BY j.id
"""


def audit_attempts(scan_ids, assessment_ids, since_id: int = 0) -> str:
    return f"""
SELECT e.id::bigint AS id, e.job_kind::text AS job_kind, e.job_id::bigint AS job_id, e.event::text AS event,
       (e.payload->>'outcome')::text AS outcome, e.created_at::text AS created_at
FROM workflows.job_audit_events e
WHERE e.id > {int(since_id)}
  AND e.event IN ('attempt_started', 'attempt_finished')
  AND (e.scan_id = ANY({id_array(scan_ids)}) OR e.assessment_id = ANY({id_array(assessment_ids)}))
ORDER BY e.id
"""
