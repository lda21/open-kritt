"""Runs every query against a real PostgreSQL with the open-kritt schema.

Skipped unless LOADTEST_PG_PORT names a local server (127.0.0.1) whose
database LOADTEST_PG_DB (default open_kritt) has database/init/*.sql applied
and accepts user LOADTEST_PG_USER (default kritt) without a password. The test
seeds a few rows in a transaction that is rolled back.
"""

import os
import subprocess

import pytest

from loadtest import integrity, queries
from loadtest.cmd import Result
from loadtest.collector import summarize_items
from loadtest.psql import PSQL_SCRIPT, Psql

PORT = os.environ.get("LOADTEST_PG_PORT")
pytestmark = pytest.mark.skipif(not PORT, reason="set LOADTEST_PG_PORT to run against a local PostgreSQL")

DB = os.environ.get("LOADTEST_PG_DB", "open_kritt")
USER = os.environ.get("LOADTEST_PG_USER", "kritt")

SEED = """
INSERT INTO public.steps (id, content, output_format, name, depth, multi_output, is_last_step, output_table)
VALUES (9001, 'x', '{}', 'inventory', 0, true, false, 'workflows.step_results');
INSERT INTO public.scans (id, workflow_id, post_script_id, repo_full, commit_sha, repo_scope, dependencies,
                          configuration, model, harness, status, scopes, jobs_started, reasoning)
VALUES (9001, 1, 1, 'example/repo', 'abc', 'all', '{}', '{}', 'm', 'codex', 'running', '{}', 3,
        '{"code": "rate_limited", "retry_count": 2}');
INSERT INTO workflows.step_metadata (id, scan_id, step_id, prev_id, prev_table, repeat_run, status, kind,
                                     run_started_at, run_time_ms, inserted_at, updated_at)
VALUES (90001, 9001, 9001, 0, NULL, 1, 'completed', 'step', now() - interval '5 min', 60000,
        now() - interval '5 min', now() - interval '4 min'),
       (90002, 9001, 9001, 0, NULL, 1, 'completed', 'step', now() - interval '3 min', 60000,
        now() - interval '3 min', now() - interval '2 min'),
       (90003, 9001, 9001, 7, 'step_results', 1, 'running', 'step', now(), 0, now(), now());
INSERT INTO workflows.step_results (step_id, scan_id, workflow_id, partition_key, prev_id, prev_table, repeat_run,
                                    json_answer, inserted_at)
VALUES (9001, 9001, 1, '9001-0', 0, NULL, 1, '{"a": 1}', now() - interval '4 min'),
       (9001, 9001, 1, '9001-0', 0, NULL, 1, '"not an object"', now() - interval '2 min');
INSERT INTO public.security_assessments (id, name, repo_full, status, stage)
VALUES (9002, 'a', 'example/repo', 'running', 'validation');
INSERT INTO workflows.assessment_jobs (id, assessment_id, stage, target_key, kind, status, attempts,
                                       rate_limit_deferrals, output_json, run_time_ms, started_at, finished_at,
                                       available_at)
VALUES (90010, 9002, 'validation', 'f1', 'model', 'completed', 1, 0, '{"ok": true}', 30000,
        now() - interval '2 min', now() - interval '1 min', now() - interval '10 min'),
       (90011, 9002, 'validation', 'f2', 'model', 'pending', 0, 1, NULL, NULL, NULL, NULL, now() - interval '1 min');
INSERT INTO workflows.job_audit_events (scan_id, assessment_id, job_kind, job_id, attempt, event, payload)
VALUES (9001, NULL, 'step', 90001, 1, 'attempt_finished',
        '{"outcome": "rate_limited", "error_code": "account_quota_limited", "tool_use": {"refusal_detected": false}}'),
       (NULL, 9002, 'assessment_validation', 90010, 1, 'attempt_finished', '{"outcome": "succeeded"}');
"""


class LocalRunner:
    """Turns ``docker exec -i <db> sh -c SCRIPT`` into a local psql with the seed in the same session."""

    def __init__(self):
        self.calls = 0

    def run(self, argv, *, input_text=None, timeout=60.0):
        assert argv[:4] == ["docker", "exec", "-i", "open-kritt-db"] and argv[-1] == PSQL_SCRIPT
        self.calls += 1
        env = dict(os.environ, POSTGRES_USER=USER, POSTGRES_DB=DB, POSTGRES_PASSWORD="", PGPORT=PORT)
        # Seed and query in one transaction that is rolled back. The seed runs outside the
        # read-only session option, so it uses a plain psql; the query runs through PSQL_SCRIPT.
        script = (
            "BEGIN;\nSET LOCAL default_transaction_read_only = off;\n"
            + SEED
            + "SET LOCAL transaction_read_only = on;\n"
            + input_text
            + "ROLLBACK;\n"
        )
        proc = subprocess.run(
            [
                "sh",
                "-c",
                PSQL_SCRIPT.replace('PGOPTIONS="-c default_transaction_read_only=on -c statement_timeout=30000" ', ""),
            ],
            input=script,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
        return Result(proc.returncode, proc.stdout, proc.stderr)


@pytest.fixture()
def psql():
    return Psql("open-kritt-db", LocalRunner())


def test_live_queries_run_and_integrity_finds_seeded_problems(psql):
    overview = psql.query(queries.db_overview())[0]
    assert overview["max_connections"] > 0 and overview["db_now"]
    items = summarize_items(psql.query(queries.item_state([9001], [9002])))
    assert items["scan:9001"]["running"] == 1 and items["scan:9001"]["deferrals"] == 2
    assert items["assessment:9002"]["pending_ready"] == 1 and items["assessment:9002"]["deferrals"] == 1
    finished = psql.query(queries.finished_jobs([9001], [9002], "2000-01-01 00:00:00+00"))
    assert sorted(r["id"] for r in finished) == [90001, 90002, 90010]
    audit = psql.query(queries.audit_events([9001], [9002], 0))
    assert {a["error_code"] for a in audit} >= {"account_quota_limited"}
    context = psql.query(queries.runner_context([90001], [], [90010]))
    assert {(r["kind"], r["detail"]) for r in context} == {("step", "inventory"), ("assessment_job", "validation")}

    scan = psql.query(queries.integrity_items([9001], [9002]))
    scan_row = next(r for r in scan if r["item_type"] == "scan")
    result = integrity.check_scan_units(
        scan_row,
        psql.query(queries.integrity_step_jobs([9001])),
        psql.query(queries.integrity_post_jobs([9001])),
        psql.query(queries.integrity_step_results([9001])),
        psql.query(queries.integrity_vulnerabilities([9001])),
    )
    kinds = sorted(p["type"] for p in result["problems"])
    assert kinds == ["duplicate_completed", "duplicate_result_write", "invalid_output", "rerun_after_completion"]
    jobs = psql.query(queries.integrity_assessment_jobs([9002]))
    assert len(jobs) == 2 and not any(j["invalid_output"] for j in jobs)
    assert psql.query(queries.audit_attempts([9001], [9002]))
