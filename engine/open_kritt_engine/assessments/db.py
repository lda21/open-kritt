"""PostgreSQL storage for security assessments.

All SQL for the assessment tables lives here. Methods take an open psycopg
connection (``dict_row``) so callers control transactions; the processor uses
short transactions and never holds a row lock while a model runs. Member scan
tables are only read.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from typing import Any

from psycopg.types.json import Jsonb

ASSESSMENT_COLUMNS = (
    "id, name, repo_full, commit_sha, status, stage, scan_ids, asvs_level, configuration, model, model_provider, "
    "harness, thinking_effort, error, created_at, updated_at, started_at, completed_at"
)
FINDING_COLUMNS = (
    "id, assessment_id, source_kind, source_scan_id, source_vulnerability_id, source_workflow_id, "
    "source_workflow_name, source_tool_run_id, finding, fingerprint, cluster_id, is_canonical, canonical_id, "
    "dedupe_method, dedupe_reason, validation_verdict, validation, cwe, cwe_status, asvs_requirements, "
    "finding_class, impact_level, rank, severity, dedupe_details"
)
JOB_COLUMNS = (
    "id, assessment_id, stage, target_key, kind, target, status, attempts, available_at, rate_limit_deferrals, "
    "prompt_sha256, output_json, error, raw_token_usage, run_time_ms, model, harness, started_at, finished_at"
)
TOOL_RUN_COLUMNS = (
    "id, assessment_id, tool_name, tool_version, category, input_format, target_description, raw_sha256, raw_bytes, "
    "status, error, finding_count, summary, created_at"
)
JOB_UPDATE_FIELDS = frozenset(
    {
        "status",
        "target",
        "attempts",
        "available_at",
        "rate_limit_deferrals",
        "prompt_sha256",
        "prompt_filled",
        "output_json",
        "error",
        "raw_token_usage",
        "run_time_ms",
        "model",
        "harness",
        "started_at",
        "finished_at",
    }
)
FINDING_UPDATE_FIELDS = frozenset(
    {
        "fingerprint",
        "cluster_id",
        "is_canonical",
        "canonical_id",
        "dedupe_method",
        "dedupe_reason",
        "dedupe_details",
        "validation_verdict",
        "validation",
        "cwe",
        "cwe_status",
        "asvs_requirements",
        "finding_class",
        "impact_level",
        "rank",
        "severity",
    }
)
JSON_FIELDS = frozenset(
    {"output_json", "raw_token_usage", "validation", "severity", "finding", "summary", "target", "dedupe_details"}
)
STEP_ANSWER_BATCH = 500


def _json(value: Any) -> Any:
    return Jsonb(value) if value is not None else None


def _set_clause(fields: dict[str, Any], allowed: frozenset[str]) -> tuple[str, list[Any]]:
    unknown = set(fields) - allowed
    if unknown:
        raise ValueError(f"unknown assessment columns: {sorted(unknown)}")
    parts: list[str] = []
    values: list[Any] = []
    for key in sorted(fields):
        parts.append(f"{key} = %s")
        values.append(_json(fields[key]) if key in JSON_FIELDS else fields[key])
    return ", ".join(parts), values


def _round_scope(refresh_round: int | None) -> tuple[str, tuple[Any, ...]]:
    """SQL limiting assessment jobs to one refresh round (every job of a round carries ``target.refresh``)."""

    if refresh_round is None:
        return "", ()
    return " AND target->>'refresh' = %s", (str(int(refresh_round)),)


class PostgresAssessmentStore:
    """Assessment persistence on top of ``Database.connect``."""

    def __init__(self, database):
        self.database = database

    def connect(self):
        return self.database.connect()

    # -- assessments ---------------------------------------------------------

    def next_assessment_ids(self, conn, *, exclude: set[int], limit: int = 10) -> list[int]:
        rows = conn.execute(
            """
            SELECT id FROM public.security_assessments
            WHERE status IN ('pending', 'running') AND NOT (id = ANY(%s))
            ORDER BY (status = 'running') DESC, updated_at ASC, id ASC
            LIMIT %s
            """,
            (sorted(exclude), limit),
        ).fetchall()
        return [int(row["id"]) for row in rows]

    def promote_waiting_assessments(self, conn) -> list[dict[str, Any]]:
        """Hand assessments launched with their scans over to processing (043 ``waiting_for_scans``).

        ``pending`` once every member scan is completed (a scan that finished with
        incomplete units is ``completed`` too); ``needs_decision`` when a member scan
        failed, was stopped or no longer exists. Rows waiting on queued, running or
        paused scans are left alone. Only rows still ``waiting_for_scans`` are
        updated, so a concurrent operator action on the row always wins.
        """

        return conn.execute(
            """
            WITH members AS (
                SELECT a.id,
                       cardinality(a.scan_ids) AS wanted,
                       count(s.id) AS found,
                       count(s.id) FILTER (WHERE s.status = 'completed') AS done,
                       coalesce(
                           array_agg(s.id ORDER BY s.id) FILTER (WHERE s.status IN ('failed', 'stopped')),
                           ARRAY[]::bigint[]
                       ) AS broken
                FROM public.security_assessments a
                LEFT JOIN public.scans s ON s.id = ANY (a.scan_ids)
                WHERE a.status = 'waiting_for_scans'
                GROUP BY a.id
            ), decided AS (
                SELECT id,
                       wanted > 0 AND done = wanted AS ready,
                       CASE
                           WHEN found < wanted THEN
                               'A member scan no longer exists. Proceed without it or cancel the assessment.'
                           ELSE
                               'Member scan(s) #' || array_to_string(broken, ', #') ||
                               ' failed or were stopped. Retry them or proceed without them.'
                       END AS message
                FROM members
                WHERE (wanted > 0 AND done = wanted) OR found < wanted OR cardinality(broken) > 0
            )
            UPDATE public.security_assessments a
            SET status = CASE WHEN d.ready THEN 'pending' ELSE 'needs_decision' END,
                error = CASE WHEN d.ready THEN NULL ELSE d.message END,
                updated_at = now()
            FROM decided d
            WHERE a.id = d.id AND a.status = 'waiting_for_scans'
            RETURNING a.id, a.status
            """
        ).fetchall()

    def load_assessment(self, conn, assessment_id: int) -> dict[str, Any] | None:
        return conn.execute(
            f"SELECT {ASSESSMENT_COLUMNS} FROM public.security_assessments WHERE id = %s", (assessment_id,)
        ).fetchone()

    def lock_assessment(self, conn, assessment_id: int) -> dict[str, Any] | None:
        return conn.execute(
            f"SELECT {ASSESSMENT_COLUMNS} FROM public.security_assessments WHERE id = %s FOR UPDATE",
            (assessment_id,),
        ).fetchone()

    def mark_running(self, conn, assessment_id: int) -> None:
        conn.execute(
            """
            UPDATE public.security_assessments
            SET status = 'running', error = NULL, started_at = coalesce(started_at, now()), updated_at = now()
            WHERE id = %s
            """,
            (assessment_id,),
        )

    def set_stage(self, conn, assessment_id: int, stage: str) -> None:
        conn.execute(
            "UPDATE public.security_assessments SET stage = %s, updated_at = now() WHERE id = %s",
            (stage, assessment_id),
        )

    def set_configuration_value(self, conn, assessment_id: int, key: str, value: Any) -> None:
        """Set one top-level key of the assessment configuration, leaving the other keys as they are."""

        conn.execute(
            """
            UPDATE public.security_assessments
            SET configuration = jsonb_set(configuration, ARRAY[%s]::text[], %s::jsonb, true), updated_at = now()
            WHERE id = %s
            """,
            (key, Jsonb(value), assessment_id),
        )

    def touch(self, conn, assessment_id: int) -> None:
        conn.execute("UPDATE public.security_assessments SET updated_at = now() WHERE id = %s", (assessment_id,))

    def fail_assessment(self, conn, assessment_id: int, error: str) -> None:
        conn.execute(
            """
            UPDATE public.security_assessments
            SET status = 'failed', error = %s, updated_at = now()
            WHERE id = %s AND status IN ('pending', 'running')
            """,
            (error, assessment_id),
        )

    def pause_assessment(self, conn, assessment_id: int, reason: str) -> None:
        """Stop a running assessment for an operator decision (resumable: stopped -> pending)."""

        conn.execute(
            """
            UPDATE public.security_assessments
            SET status = 'stopped', error = %s, updated_at = now()
            WHERE id = %s AND status IN ('pending', 'running')
            """,
            (reason, assessment_id),
        )

    def store_report(self, conn, assessment_id: int, report: dict[str, Any], markdown: str) -> None:
        conn.execute(
            """
            UPDATE public.security_assessments
            SET report = %s, report_markdown = %s, updated_at = now()
            WHERE id = %s
            """,
            (Jsonb(report), markdown, assessment_id),
        )

    def complete_assessment(self, conn, assessment_id: int) -> None:
        # The report is built in the report stage, while the assessment is still running: the
        # status it records is set to completed here, in the transaction that completes it.
        conn.execute(
            """
            UPDATE public.security_assessments
            SET status = 'completed', stage = 'completed', completed_at = now(), updated_at = now(),
                report = CASE
                    WHEN jsonb_typeof(report -> 'assessment') = 'object'
                    THEN jsonb_set(
                        jsonb_set(report, '{assessment,status}', '"completed"'::jsonb),
                        '{assessment,completed_at}',
                        -- ISO-8601 in UTC, as the report's other timestamps (generated_at).
                        to_jsonb(to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"'))
                    )
                    ELSE report
                END
            WHERE id = %s AND status = 'running'
            """,
            (assessment_id,),
        )

    def load_severity_ranker(self, conn, ranker_id: int | None) -> dict[str, Any] | None:
        # ``scoring`` (037) and ``mode`` (035) are read through to_jsonb so older bases still load.
        if ranker_id is not None:
            return conn.execute(
                """
                SELECT r.id, r.name, r.content, to_jsonb(r) ->> 'scoring' AS scoring
                FROM public.severity_rankers r WHERE r.id = %s
                """,
                (ranker_id,),
            ).fetchone()
        # Default: the seeded evidence-based (CVSS 4.0) neutral ranker when installed, else the first
        # neutral ranker. An assessment that already ranked a batch keeps its ranker (see the processor).
        return conn.execute(
            """
            SELECT r.id, r.name, r.content, to_jsonb(r) ->> 'scoring' AS scoring
            FROM public.severity_rankers r
            WHERE to_jsonb(r) ->> 'mode' = 'neutral' OR r.name ILIKE '%%neutral%%'
            ORDER BY (to_jsonb(r) ->> 'scoring' = 'cvss4_evidence') DESC NULLS LAST,
                     (to_jsonb(r) ->> 'mode' = 'neutral') DESC NULLS LAST,
                     r.id ASC
            LIMIT 1
            """
        ).fetchone()

    # -- member scans (read only) -------------------------------------------

    def load_member_scans(self, conn, scan_ids: list[int]) -> list[dict[str, Any]]:
        return conn.execute(
            "SELECT * FROM public.scans WHERE id = ANY(%s) ORDER BY id ASC", (list(scan_ids),)
        ).fetchall()

    def load_member_vulnerabilities(self, conn, scan_id: int) -> list[dict[str, Any]]:
        return conn.execute(
            """
            SELECT v.id, v.scan_id, v.workflow_id, v.json_answer, v.dedupe_is_canonical, w.name AS workflow_name
            FROM workflows.vulnerabilities v
            LEFT JOIN public.llm_workflows w ON w.id = v.workflow_id
            WHERE v.scan_id = %s
            ORDER BY v.id ASC
            """,
            (scan_id,),
        ).fetchall()

    def iter_step_answers(self, conn, scan_id: int) -> Iterator[Any]:
        last_id = 0
        while True:
            rows = conn.execute(
                """
                SELECT id, json_answer FROM workflows.step_results
                WHERE scan_id = %s AND id > %s
                ORDER BY id ASC
                LIMIT %s
                """,
                (scan_id, last_id, STEP_ANSWER_BATCH),
            ).fetchall()
            if not rows:
                return
            for row in rows:
                yield row["json_answer"]
            last_id = int(rows[-1]["id"])

    def iter_member_finding_answers(self, conn, scan_id: int) -> Iterator[Any]:
        rows = conn.execute(
            "SELECT json_answer, post_script_answer FROM workflows.vulnerabilities WHERE scan_id = %s", (scan_id,)
        ).fetchall()
        for row in rows:
            yield row["json_answer"]
            yield row["post_script_answer"]

    def load_member_analysis_gaps(self, conn, scan_id: int, *, limit: int = 1000) -> list[dict[str, Any]]:
        """Analysis-step units of a member scan that never completed (every attempt failed, refused or stopped).

        One row per step lineage (step, input, repeat run) with no ``completed`` metadata row. ``refused`` is set
        when an attempt was blocked by the provider's safety policy; ``input_answer`` is the step result the unit
        consumed, for a scope label.
        """

        return conn.execute(
            """
            WITH units AS (
                SELECT m.step_id, m.prev_table, m.prev_id, m.repeat_run,
                       max(m.workflow_id)::bigint AS workflow_id,
                       count(*) FILTER (WHERE m.error LIKE 'attempt %%') AS attempts,
                       bool_or(coalesce(m.error, '') LIKE '%%cyber_safety_blocked%%') AS refused,
                       (array_agg(m.error ORDER BY (m.error LIKE 'attempt %%'), m.id DESC)
                           FILTER (WHERE m.error IS NOT NULL))[1] AS error,
                       (array_agg(m.status ORDER BY m.id DESC))[1] AS last_status
                FROM workflows.step_metadata m
                WHERE m.scan_id = %s AND m.kind = 'step'
                GROUP BY m.step_id, m.prev_table, m.prev_id, m.repeat_run
                HAVING NOT bool_or(m.status = 'completed')
                   AND bool_or(m.status IN ('failed', 'interrupted', 'stopped'))
            )
            SELECT u.*, s.name AS step_name, s.depth AS step_depth, w.name AS workflow_name,
                   r.json_answer AS input_answer
            FROM units u
            LEFT JOIN public.steps s ON s.id = u.step_id
            LEFT JOIN public.llm_workflows w ON w.id = u.workflow_id
            LEFT JOIN LATERAL (
                SELECT sr.json_answer FROM workflows.step_results sr
                WHERE u.prev_table = 'workflows.step_results' AND sr.id = u.prev_id AND sr.scan_id = %s
                LIMIT 1
            ) r ON true
            ORDER BY u.step_id ASC, u.prev_id ASC NULLS FIRST, u.repeat_run ASC NULLS FIRST
            LIMIT %s
            """,
            (scan_id, scan_id, limit),
        ).fetchall()

    def load_workflow_names(self, conn, workflow_ids: list[int]) -> dict[int, str]:
        rows = conn.execute(
            "SELECT id, name FROM public.llm_workflows WHERE id = ANY(%s)", ([int(value) for value in workflow_ids],)
        ).fetchall()
        return {int(row["id"]): row["name"] for row in rows}

    # -- tool runs ------------------------------------------------------------

    def load_tool_runs(self, conn, assessment_id: int, *, with_raw: bool = False) -> list[dict[str, Any]]:
        columns = TOOL_RUN_COLUMNS + (", raw" if with_raw else "")
        return conn.execute(
            f"SELECT {columns} FROM workflows.assessment_tool_runs WHERE assessment_id = %s ORDER BY id ASC",
            (assessment_id,),
        ).fetchall()

    def update_tool_run(self, conn, run_id: int, *, status: str, error: str | None, finding_count: int, summary):
        conn.execute(
            """
            UPDATE workflows.assessment_tool_runs
            SET status = %s, error = %s, finding_count = %s, summary = %s, updated_at = now()
            WHERE id = %s
            """,
            (status, error, finding_count, Jsonb(summary or {}), run_id),
        )

    # -- findings -------------------------------------------------------------

    def load_findings(self, conn, assessment_id: int) -> list[dict[str, Any]]:
        return conn.execute(
            f"SELECT {FINDING_COLUMNS} FROM workflows.assessment_findings WHERE assessment_id = %s ORDER BY id ASC",
            (assessment_id,),
        ).fetchall()

    def delete_findings(self, conn, assessment_id: int, *, source_kind: str) -> None:
        conn.execute(
            "DELETE FROM workflows.assessment_findings WHERE assessment_id = %s AND source_kind = %s",
            (assessment_id, source_kind),
        )

    def insert_findings(self, conn, assessment_id: int, records: list[dict[str, Any]]) -> list[int]:
        ids: list[int] = []
        for record in records:
            row = conn.execute(
                """
                INSERT INTO workflows.assessment_findings (
                    assessment_id, source_kind, source_scan_id, source_vulnerability_id, source_workflow_id,
                    source_workflow_name, source_tool_run_id, finding, fingerprint, cwe, cwe_status,
                    asvs_requirements, finding_class
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    assessment_id,
                    record["source_kind"],
                    record.get("source_scan_id"),
                    record.get("source_vulnerability_id"),
                    record.get("source_workflow_id"),
                    record.get("source_workflow_name"),
                    record.get("source_tool_run_id"),
                    Jsonb(record["finding"]),
                    record.get("fingerprint"),
                    record.get("cwe"),
                    record.get("cwe_status"),
                    list(record.get("asvs_requirements") or []),
                    record.get("finding_class"),
                ),
            ).fetchone()
            ids.append(int(row["id"]))
        return ids

    def update_finding(self, conn, finding_id: int, **fields: Any) -> None:
        if not fields:
            return
        clause, values = _set_clause(fields, FINDING_UPDATE_FIELDS)
        conn.execute(
            f"UPDATE workflows.assessment_findings SET {clause}, updated_at = now() WHERE id = %s",
            (*values, finding_id),
        )

    # -- jobs -----------------------------------------------------------------

    def plan_exists(self, conn, assessment_id: int, stage: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM workflows.assessment_jobs WHERE assessment_id = %s AND stage = %s AND kind = 'plan'",
            (assessment_id, stage),
        ).fetchone()
        return row is not None

    def insert_jobs(self, conn, assessment_id: int, stage: str, specs: list[dict[str, Any]]) -> None:
        for spec in specs:
            conn.execute(
                """
                INSERT INTO workflows.assessment_jobs
                    (assessment_id, stage, target_key, kind, target, status, output_json, error, finished_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, CASE WHEN %s IN ('completed', 'skipped') THEN now() END)
                ON CONFLICT (assessment_id, stage, target_key) DO NOTHING
                """,
                (
                    assessment_id,
                    stage,
                    spec["target_key"],
                    spec.get("kind", "model"),
                    Jsonb(spec.get("target") or {}),
                    spec.get("status", "pending"),
                    _json(spec.get("output_json")),
                    spec.get("error"),
                    spec.get("status", "pending"),
                ),
            )

    def requeue_orphaned_jobs(self, conn, assessment_id: int, *, started_before: datetime) -> int:
        rows = conn.execute(
            """
            UPDATE workflows.assessment_jobs
            SET status = 'pending', error = 'interrupted by an engine restart; requeued', updated_at = now()
            WHERE assessment_id = %s AND status = 'running' AND (started_at IS NULL OR started_at < %s)
            RETURNING id
            """,
            (assessment_id, started_before),
        ).fetchall()
        return len(rows)

    def delay_pending_model_jobs(
        self, conn, assessment_id: int, *, until: datetime, exclude_job_id: int | None = None
    ) -> int:
        """Hold every pending model job of the assessment until ``until``; deferral counters are unchanged."""

        rows = conn.execute(
            """
            UPDATE workflows.assessment_jobs
            SET available_at = %s, updated_at = now()
            WHERE assessment_id = %s AND status = 'pending' AND kind = 'model' AND available_at < %s
              AND id <> %s
            RETURNING id
            """,
            (until, assessment_id, until, exclude_job_id if exclude_job_id is not None else -1),
        ).fetchall()
        return len(rows)

    def claim_job(
        self,
        conn,
        assessment_id: int,
        stage: str,
        *,
        now: datetime,
        serial: bool,
        refresh_round: int | None = None,
    ) -> dict[str, Any] | None:
        """Claim the next pending job of a stage.

        While a refresh round is active (``refresh_round``) only that round's jobs are claimed: a job of an
        earlier run that a retry re-queued must not run again inside the round.
        """

        scope, scope_args = _round_scope(refresh_round)
        if serial:
            running = conn.execute(
                f"""
                SELECT 1 FROM workflows.assessment_jobs
                WHERE assessment_id = %s AND stage = %s AND status = 'running' AND kind <> 'plan'{scope}
                LIMIT 1
                """,
                (assessment_id, stage, *scope_args),
            ).fetchone()
            if running is not None:
                return None
        row = conn.execute(
            f"""
            SELECT {JOB_COLUMNS} FROM workflows.assessment_jobs
            WHERE assessment_id = %s AND stage = %s AND status = 'pending' AND kind <> 'plan' AND available_at <= %s{scope}
            ORDER BY id ASC
            LIMIT 1
            FOR UPDATE SKIP LOCKED
            """,
            (assessment_id, stage, now, *scope_args),
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            """
            UPDATE workflows.assessment_jobs
            SET status = 'running', started_at = %s, error = NULL, updated_at = now()
            WHERE id = %s
            """,
            (now, row["id"]),
        )
        return {**row, "status": "running", "started_at": now}

    def load_job_targets(self, conn, assessment_id: int, stage: str) -> list[dict[str, Any]]:
        """The jobs of a stage without their prompts and outputs (which can be large)."""

        return conn.execute(
            """
            SELECT id, assessment_id, stage, target_key, kind, target, status, error,
                   CASE WHEN kind = 'plan' THEN output_json END AS plan_output
            FROM workflows.assessment_jobs
            WHERE assessment_id = %s AND stage = %s
            ORDER BY id ASC
            """,
            (assessment_id, stage),
        ).fetchall()

    def load_plan_rows(self, conn, assessment_id: int) -> list[dict[str, Any]]:
        """The stage plans of an assessment: ``id``, ``stage`` and ``output_json``."""

        return conn.execute(
            """
            SELECT id, stage, output_json FROM workflows.assessment_jobs
            WHERE assessment_id = %s AND kind = 'plan'
            ORDER BY id ASC
            """,
            (assessment_id,),
        ).fetchall()

    def count_ranked_findings(self, conn, assessment_id: int) -> int:
        row = conn.execute(
            "SELECT count(*) AS n FROM workflows.assessment_findings WHERE assessment_id = %s AND rank IS NOT NULL",
            (assessment_id,),
        ).fetchone()
        return int(row["n"])

    def count_open_jobs(self, conn, assessment_id: int, stage: str, *, refresh_round: int | None = None) -> int:
        scope, scope_args = _round_scope(refresh_round)
        row = conn.execute(
            f"""
            SELECT count(*) AS n FROM workflows.assessment_jobs
            WHERE assessment_id = %s AND stage = %s AND status IN ('pending', 'running') AND kind <> 'plan'{scope}
            """,
            (assessment_id, stage, *scope_args),
        ).fetchone()
        return int(row["n"])

    def count_model_jobs(self, conn, assessment_id: int) -> int:
        row = conn.execute(
            "SELECT count(*) AS n FROM workflows.assessment_jobs WHERE assessment_id = %s AND kind = 'model'",
            (assessment_id,),
        ).fetchone()
        return int(row["n"])

    def load_jobs(self, conn, assessment_id: int, stage: str | None = None) -> list[dict[str, Any]]:
        if stage is None:
            return conn.execute(
                f"SELECT {JOB_COLUMNS} FROM workflows.assessment_jobs WHERE assessment_id = %s ORDER BY id ASC",
                (assessment_id,),
            ).fetchall()
        return conn.execute(
            f"""
            SELECT {JOB_COLUMNS} FROM workflows.assessment_jobs
            WHERE assessment_id = %s AND stage = %s ORDER BY id ASC
            """,
            (assessment_id, stage),
        ).fetchall()

    def update_job(self, conn, job_id: int, **fields: Any) -> None:
        if not fields:
            return
        clause, values = _set_clause(fields, JOB_UPDATE_FIELDS)
        conn.execute(
            f"UPDATE workflows.assessment_jobs SET {clause}, updated_at = now() WHERE id = %s", (*values, job_id)
        )

    def reset_failed_jobs(self, conn, assessment_id: int, stage: str) -> int:
        rows = conn.execute(
            """
            UPDATE workflows.assessment_jobs
            SET status = 'pending', available_at = now(), updated_at = now()
            WHERE assessment_id = %s AND stage = %s AND status = 'failed' AND kind <> 'plan'
            RETURNING id
            """,
            (assessment_id, stage),
        ).fetchall()
        return len(rows)

    # -- requirements -----------------------------------------------------------

    def replace_requirements(self, conn, assessment_id: int, rows: list[dict[str, Any]]) -> None:
        conn.execute("DELETE FROM workflows.assessment_requirements WHERE assessment_id = %s", (assessment_id,))
        for row in rows:
            conn.execute(
                """
                INSERT INTO workflows.assessment_requirements (
                    assessment_id, requirement_id, section_id, chapter_id, level, status, reason,
                    verification_method, needs_runtime, needs_human, evidence, finding_ids, rationale, decided_by,
                    details
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    assessment_id,
                    row["requirement_id"],
                    row.get("section_id"),
                    row.get("chapter_id"),
                    row.get("level"),
                    row["status"],
                    row.get("reason"),
                    row.get("verification_method"),
                    bool(row.get("needs_runtime")),
                    bool(row.get("needs_human")),
                    Jsonb(row.get("evidence") or []),
                    [int(value) for value in row.get("finding_ids") or []],
                    row.get("rationale"),
                    row["decided_by"],
                    Jsonb(
                        {
                            "needs_human_sources": row.get("needs_human_sources") or [],
                            "model_status": row.get("model_status"),
                            "mapping_conflicts": row.get("mapping_conflicts") or [],
                            "method_source": row.get("method_source"),
                            "link_policy": row.get("link_policy"),
                        }
                    ),
                ),
            )

    def load_requirements(self, conn, assessment_id: int) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT requirement_id, section_id, chapter_id, level, status, reason, verification_method, needs_runtime,
                   needs_human, evidence, finding_ids, rationale, decided_by, details
            FROM workflows.assessment_requirements
            WHERE assessment_id = %s
            """,
            (assessment_id,),
        ).fetchall()
        out = []
        for row in rows:
            details = row.get("details") or {}
            out.append(
                {
                    **{key: value for key, value in row.items() if key != "details"},
                    "finding_ids": [int(value) for value in row.get("finding_ids") or []],
                    "needs_human_sources": details.get("needs_human_sources") or [],
                    "model_status": details.get("model_status"),
                    "mapping_conflicts": details.get("mapping_conflicts") or [],
                    "method_source": details.get("method_source"),
                    "link_policy": details.get("link_policy"),
                }
            )
        return out

    # -- artifact retention (cleanup hook) -------------------------------------

    def artifact_retention(
        self,
        conn,
        *,
        retain_finished_after: datetime,
        retain_inactive_after: datetime,
        job_offset: int,
        evidence_offset: int,
    ) -> tuple[set[int], list[dict[str, Any]]]:
        """Workspace ids and member-scan cache specs that active or recently stopped assessments still need."""

        workspace_rows = conn.execute(
            """
            SELECT (%s::bigint + j.id)::bigint AS workspace_id
            FROM workflows.assessment_jobs j
            WHERE j.kind <> 'plan' AND (j.status = 'running' OR j.updated_at >= %s)
            UNION ALL
            SELECT (%s::bigint + a.id)::bigint AS workspace_id
            FROM public.security_assessments a
            WHERE a.status IN ('pending', 'running') OR (a.status = 'stopped' AND a.updated_at >= %s)
            """,
            (job_offset, retain_finished_after, evidence_offset, retain_inactive_after),
        ).fetchall()
        scans = conn.execute(
            """
            SELECT DISTINCT s.id, s.repo_kind, s.repo_full, s.commit_sha, s.dependencies, s.dependencies_detail
            FROM public.security_assessments a
            JOIN public.scans s ON s.id = ANY(a.scan_ids)
            WHERE a.status IN ('pending', 'running') OR (a.status = 'stopped' AND a.updated_at >= %s)
            """,
            (retain_inactive_after,),
        ).fetchall()
        return {int(row["workspace_id"]) for row in workspace_rows}, list(scans)
