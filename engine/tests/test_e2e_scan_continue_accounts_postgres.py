"""End to end on PostgreSQL: continue a scan cut by its job limit while logins run out and are switched off.

Production shape: a three-depth workflow (discover -> trace -> investigate) where each trace
fans out to several investigations, a job limit that cuts the scan with ``job_limit_action``
``complete`` (so it is post-processed and completed with units left unstarted), then the
"Continue scan" action of the backend (real code, see e2e_backend_actions.mjs) raises the
limit, possibly more than once. Two Codex logins are configured: ``A`` holds the scan's
access program for the model, ``B`` does not. The engine runs for real on several threads;
only the checkout and the model are stubs (see e2e_candidate_support.py).
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from e2e_candidate_support import (
    ACTIVE_SCAN_STATUSES,
    DATABASE_URL,
    MODEL,
    PROGRAM,
    Accounts,
    Dispatches,
    backend,
    json_after,
    patch_workspaces,
    requires_backend,
    requires_postgres,
    run_threads,
)

from open_kritt_engine.account_pool import POOL
from open_kritt_engine.db import Database
from open_kritt_engine.operations_metrics import bottleneck
from open_kritt_engine.schema import EXTRACTOR_HELPER_FIELD
from open_kritt_engine.worker import Worker

pytestmark = [requires_postgres, requires_backend]

ENTRIES = 5
TRACES_PER_ENTRY = 3
TOTAL_UNITS = 1 + ENTRIES + ENTRIES * TRACES_PER_ENTRY  # 17
FIRST_LIMIT = 7
WORKERS = 4
TERMINAL = ("completed", "stopped", "failed", "paused")


def result(payload_results):
    from assessment_fakes import FakeResult

    return FakeResult(
        payload={EXTRACTOR_HELPER_FIELD: True, "stub": False, "stub_explanation": "", "results": payload_results},
        usage={"input_tokens": 1, "output_tokens": 1},
    )


CWES = ("CWE-89", "CWE-79", "CWE-22", "CWE-918")
FINDING_FORMAT = {
    "title": "string",
    "summary": "string",
    "finding_class": "string",
    "vulnerability_type": "string",
    "cwe": "string",
    "asvs_requirements": "array",
    "file_path": "string",
    "line": "number",
    "evidence_locations": "array",
    "explanation": "string",
    "attack_scenario": "string",
    "preconditions": "array",
    "assumptions": "array",
    "malicious_actor": "string",
    "malicious_input_example": "string",
    "trigger_flow": "array",
    "confidence": "string",
    "verification_needed": "string",
    "recommendation": "string",
}


def investigation_finding(key: str) -> dict:
    """The finding an investigation reports. Trace 3 of an entry reaches the same sink as trace 1."""

    from test_assessment_processor import contract_finding

    entry, trace = key.split("-")
    entry_index, trace_index = int(entry[1:]), int(trace[1:])
    sink = 1 if trace_index == 3 else trace_index
    line = 10 + sink
    path = f"src/module_{entry_index}_{sink}.py"
    return contract_finding(
        title=f"Finding {key}",
        summary=f"Weakness reached through {key}.",
        cwe=CWES[entry_index % len(CWES)],
        file_path=path,
        line=line,
        evidence_locations=[f"{path}:{line}"],
        trigger_flow=[f"{path}:{line} handler - sink"],
    )


class ScanHarness:
    """Stub model for the workflow steps and the scan's dedupe and ranker post-processing."""

    def __init__(self, dispatches: Dispatches):
        self.dispatches = dispatches
        self.before_call = None

    def run(self, *, prompt, schema, repo_dir, model, thinking_effort, env, runner_image=None, **_):
        assert model == MODEL
        kind, key = self.classify(prompt)
        login = self.dispatches.record(kind, key, env)
        if self.before_call is not None:
            self.before_call(kind, key, login)
        self.dispatches.check(login, key)
        from assessment_fakes import FakeResult

        if kind == "discover":
            return result([{"entry": f"E{index}"} for index in range(1, ENTRIES + 1)])
        if kind == "trace":
            return result([{"trace": f"{key}-T{index}"} for index in range(1, TRACES_PER_ENTRY + 1)])
        if kind == "investigate":
            return result([investigation_finding(key)])
        if kind == "dedupe":
            anchors = json_after(prompt, "Canonical anchors JSON:")
            targets = json_after(prompt, "Target findings JSON:")
            # Findings at the same sink (file and line) are one vulnerability.
            by_sink: dict[tuple, list[int]] = {}
            for anchor in anchors:
                by_sink.setdefault((anchor["file_path"], anchor["line"]), [anchor["id"]])
            clusters: dict[tuple, list[int]] = {}
            for target in targets:
                sink = (target["file_path"], target["line"])
                clusters.setdefault(sink, list(by_sink.get(sink, []))).append(target["id"])
            payload = {
                EXTRACTOR_HELPER_FIELD: True,
                "clusters": [{"ids": ids, "reason": "same sink"} for ids in clusters.values()],
            }
            return FakeResult(payload=payload, usage={"input_tokens": 1, "output_tokens": 1})
        if kind == "ranker":
            anchors = json_after(prompt, "Ranked anchors JSON:")
            targets = json_after(prompt, "Target findings JSON:")
            rankings = [
                {
                    "id": target["id"],
                    # Interleave new findings between the ranked anchors, deterministically.
                    "rank": (target["id"] * 7) % (len(anchors) + 1) + 0.5,
                    "impact_level": "high",
                    "minimum_reward": 0,
                    "maximum_reward": 1,
                    "reasoning": "stub",
                    "root_bug": "stub",
                }
                for target in targets
            ]
            payload = {EXTRACTOR_HELPER_FIELD: True, "rankings": rankings, "summary": "", "missing_from_prompt": ""}
            return FakeResult(payload=payload, usage={"input_tokens": 1, "output_tokens": 1})
        raise AssertionError(f"unexpected prompt kind {kind}")

    @staticmethod
    def classify(prompt: str) -> tuple[str, str]:
        if "E2E-INVESTIGATE" in prompt:
            return "investigate", prompt.split("E2E-INVESTIGATE trace=")[1].split()[0]
        if "E2E-TRACE" in prompt:
            return "trace", prompt.split("E2E-TRACE entry=")[1].split()[0]
        if "E2E-DISCOVER" in prompt:
            return "discover", "discover"
        if "semantic deduplication" in prompt:
            return "dedupe", "dedupe"
        if "bug bounty triager" in prompt:
            return "ranker", "ranker"
        raise AssertionError("unrecognised prompt")


@pytest.fixture
def scan_env(tmp_path, monkeypatch):
    from psycopg.types.json import Jsonb

    db = Database(DATABASE_URL)
    with db.connect() as conn:
        busy = conn.execute(
            "SELECT count(*) AS n FROM public.scans WHERE status = ANY(%s)", (list(ACTIVE_SCAN_STATUSES),)
        ).fetchone()["n"]
        if busy:
            pytest.skip("another scan is active in the test database")
        previous_catalog = conn.execute("SELECT * FROM public.model_catalogs WHERE provider = 'codex'").fetchone()
        step_ids = []
        for name, depth, multi, last, content, output in (
            ("discover", 0, True, False, "E2E-DISCOVER", {"entry": "string"}),
            ("trace", 1, True, False, "E2E-TRACE entry={{entry}} end", {"trace": "string"}),
            (
                "investigate",
                2,
                False,
                True,
                "E2E-INVESTIGATE trace={{trace}} end",
                FINDING_FORMAT,
            ),
        ):
            step_ids.append(
                conn.execute(
                    """
                    INSERT INTO public.steps (content, output_format, name, depth, multi_output, is_last_step,
                                              output_table)
                    VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id
                    """,
                    (
                        content,
                        json.dumps(output),
                        name,
                        depth,
                        multi,
                        last,
                        "workflows.vulnerabilities" if last else "workflows.step_results",
                    ),
                ).fetchone()["id"]
            )
        workflow_id = conn.execute(
            "INSERT INTO public.llm_workflows (step_ids, name) VALUES (%s, 'e2e continue') RETURNING id",
            (step_ids,),
        ).fetchone()["id"]
        conn.execute(
            """
            INSERT INTO public.model_catalogs (provider, models, default_model, fetched_at)
            VALUES ('codex', %s, %s, now())
            ON CONFLICT (provider) DO UPDATE SET models = EXCLUDED.models, default_model = EXCLUDED.default_model,
                last_error = NULL, fetched_at = now()
            """,
            (Jsonb([{"id": MODEL, "thinkingEfforts": ["medium"], "accessPrograms": ["standard", PROGRAM]}]), MODEL),
        )
        scan_id = conn.execute(
            """
            INSERT INTO public.scans
                (workflow_id, post_script_id, repo_full, commit_sha, repo_scope, dependencies, configuration, model,
                 model_provider, harness, thinking_effort, status, scopes, job_limit)
            VALUES (%s, 987654321, 'example/app', 'abc123', 'full', '{}', %s, %s, 'codex', 'codex', 'medium',
                    'pending', '{"files": [], "lines": []}', %s)
            RETURNING id
            """,
            (workflow_id, Jsonb({"job_limit_action": "complete", "codex_access_program": PROGRAM}), MODEL, FIRST_LIMIT),
        ).fetchone()["id"]

    accounts = Accounts(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    patch_workspaces(monkeypatch, str(repo))
    dispatches = Dispatches(accounts)
    harness = ScanHarness(dispatches)
    config = SimpleNamespace(
        data_dir=accounts.data_dir,
        database_url=DATABASE_URL,
        checkout_cache_dir=None,
        github_token=None,
        workspace_setup_concurrency=WORKERS,
    )
    worker = Worker(config, db=db)
    monkeypatch.setattr(worker, "_worker_can_pick_job", lambda _worker_id: True)
    monkeypatch.setattr(worker, "_ensure_scan_cache_prewarmed", lambda *_args, **_kwargs: False)
    monkeypatch.setattr(worker, "_new_scan_container_allowed", lambda _scan_id: True)
    monkeypatch.setattr(worker, "_memory_allows_new_runner", lambda: True)
    monkeypatch.setattr(worker, "_schedule_post_task_cleanup", lambda: None)
    monkeypatch.setattr(worker, "_harness_for_model_selection", lambda _selection: harness)
    env = SimpleNamespace(
        db=db, scan_id=scan_id, accounts=accounts, dispatches=dispatches, harness=harness, worker=worker
    )
    yield env
    POOL.reset()
    with db.connect() as conn:
        conn.execute("DELETE FROM workflows.vulnerabilities WHERE scan_id = %s", (scan_id,))
        conn.execute("DELETE FROM workflows.step_results WHERE scan_id = %s", (scan_id,))
        conn.execute("DELETE FROM workflows.step_metadata WHERE scan_id = %s", (scan_id,))
        conn.execute("DELETE FROM workflows.post_process_metadata WHERE scan_id = %s", (scan_id,))
        conn.execute("DELETE FROM public.scans WHERE id = %s", (scan_id,))
        conn.execute("DELETE FROM public.llm_workflows WHERE id = %s", (workflow_id,))
        conn.execute("DELETE FROM public.steps WHERE id = ANY(%s)", (step_ids,))
        if previous_catalog is None:
            conn.execute("DELETE FROM public.model_catalogs WHERE provider = 'codex'")
        else:
            conn.execute(
                "UPDATE public.model_catalogs SET models = %s, default_model = %s, last_error = %s "
                "WHERE provider = 'codex'",
                (Jsonb(previous_catalog["models"]), previous_catalog["default_model"], previous_catalog["last_error"]),
            )


# -- helpers ------------------------------------------------------------------------------


def scan_row(env):
    with env.db.connect() as conn:
        return conn.execute("SELECT * FROM public.scans WHERE id = %s", (env.scan_id,)).fetchone()


def vulnerabilities(env):
    with env.db.connect() as conn:
        return conn.execute(
            "SELECT * FROM workflows.vulnerabilities WHERE scan_id = %s ORDER BY id", (env.scan_id,)
        ).fetchall()


def step_rows(env):
    with env.db.connect() as conn:
        return conn.execute(
            "SELECT * FROM workflows.step_metadata WHERE scan_id = %s AND coalesce(kind, 'step') = 'step' ORDER BY id",
            (env.scan_id,),
        ).fetchall()


def run_scan(env, *, until=None, workers=WORKERS):
    def done():
        row = scan_row(env)
        return (until or (lambda row: row["status"] in TERMINAL))(row)

    run_threads(env.worker.run_scan_once, until=done, workers=workers)
    return scan_row(env)


def waiting_and_idle(row):
    return row["status"] in TERMINAL or row["status"] == "rate_limited"


def release_deferral(env):
    """Time passes: the deferred scan is due again (the account pool's clock is advanced separately)."""

    with env.db.connect() as conn:
        conn.execute(
            """
            UPDATE public.scans
            SET reasoning = jsonb_set(reasoning, '{retry_after}', to_jsonb(now() - interval '1 second')),
                updated_at = now() - interval '1 hour'
            WHERE id = %s AND status = 'rate_limited'
            """,
            (env.scan_id,),
        )


def vulnerability_snapshot(rows):
    return {
        row["id"]: (
            json.dumps(row["json_answer"], sort_keys=True),
            row["dedupe_is_canonical"],
            row["dedupe_canonical_id"],
            row["dedupe_cluster_id"],
            row["bounty_rank_impact_level"],
            row["bounty_rank_reasoning"],
        )
        for row in rows
    }


def canonical_order(rows):
    ranked = [row for row in rows if row["dedupe_is_canonical"] is True]
    assert all(row["bounty_rank"] is not None for row in ranked), "every canonical finding is ranked"
    ranked.sort(key=lambda row: row["bounty_rank"])
    assert [row["bounty_rank"] for row in ranked] == list(range(1, len(ranked) + 1)), "ranks are 1..N"
    return [row["id"] for row in ranked]


def completed_unit_keys(env):
    return sorted(
        (row["step_id"], row["prev_id"] or 0, row["prev_table"], row["repeat_run"] or 1)
        for row in step_rows(env)
        if row["status"] == "completed"
    )


def assert_only_entitled_dispatches(env):
    assert env.dispatches.logins() <= {"A"}, "a job was sent with a login that lacks the access program"


def not_started(row):
    return [unit for unit in (row["reasoning"] or {}).get("incomplete_units") or [] if unit["status"] == "not_started"]


# -- the test -------------------------------------------------------------------------------


def test_continue_scan_with_account_exhaustion_toggle_and_block(scan_env):
    env = scan_env

    # Phase 1: the job limit cuts the scan; job_limit_action "complete" post-processes it.
    row = run_scan(env)
    assert row["status"] == "completed", row["reasoning"]
    assert row["reasoning"]["code"] == "job_limit_reached"
    assert row["jobs_started"] == FIRST_LIMIT
    first_not_started = not_started(row)
    assert first_not_started, "units are left unstarted"
    assert {unit["step_name"] for unit in first_not_started} <= {"trace", "investigate"}
    assert_only_entitled_dispatches(env)
    first_vulns = vulnerabilities(env)
    assert first_vulns, "the cut scan produced findings"
    first_snapshot = vulnerability_snapshot(first_vulns)
    first_order = canonical_order(first_vulns)
    first_units = completed_unit_keys(env)
    preview = backend("continuation", env.scan_id)
    assert preview["ok"] and preview["result"]["outcome"]["notStarted"] == len(first_not_started)
    assert preview["result"]["estimate"]["estimatedJobs"] >= len(first_not_started)

    # Continuing needs a limit above what was used, and the access program must still be offered.
    refused = backend("continue-scan", env.scan_id, FIRST_LIMIT)
    assert refused["ok"] and refused["result"]["kind"] == "conflict"
    with env.db.connect() as conn:
        conn.execute(
            "UPDATE public.model_catalogs SET models = jsonb_build_array(jsonb_build_object('id', %s::text, "
            "'thinkingEfforts', jsonb_build_array('medium'), 'accessPrograms', jsonb_build_array('standard'))) "
            "WHERE provider = 'codex'",
            (MODEL,),
        )
    unavailable = backend("continue-scan", env.scan_id, 12)
    assert unavailable["ok"] is False and unavailable["name"] == "ValidationError", unavailable
    with env.db.connect() as conn:
        conn.execute(
            "UPDATE public.model_catalogs SET models = jsonb_build_array(jsonb_build_object('id', %s::text, "
            "'thinkingEfforts', jsonb_build_array('medium'), 'accessPrograms', jsonb_build_array('standard', %s::text))) "
            "WHERE provider = 'codex'",
            (MODEL, PROGRAM),
        )
    assert scan_row(env)["status"] == "completed", "refused continuations change nothing"

    # Phase 2: continue to 12 jobs. A trace unit is refused by the provider (cyber-safety
    # block); login A then runs out of usage mid-run (bare 403 after earlier successes).
    second_limit = 12
    accepted = backend("continue-scan", env.scan_id, second_limit)
    assert accepted["ok"] and accepted["result"]["kind"] == "ok", accepted
    busy = backend("continue-scan", env.scan_id, second_limit + 1)
    assert busy["ok"] and busy["result"]["kind"] == "conflict", "a pending scan cannot be continued again"

    phase2_calls = env.dispatches.count()
    successes = {"investigate": 0}

    def before_call(kind, key, login):
        if kind == "investigate":
            successes["investigate"] += 1
            if successes["investigate"] == 3:
                env.dispatches.exhausted.add("A")

    env.harness.before_call = before_call
    row = run_scan(env, until=waiting_and_idle)
    assert row["status"] == "rate_limited", (row["status"], row["reasoning"])
    assert row["reasoning"]["limit_kind"] in ("account_quota_limited", "account_unavailable")
    assert_only_entitled_dispatches(env)
    rows = step_rows(env)
    interrupted = [item for item in rows if item["status"] == "interrupted"]
    assert interrupted, "the job that met the exhausted login is kept for a retry"
    assert not [item for item in rows if item["phase"] in ("abandoned", "given_up")], "no unit given up for usage"
    status = env.accounts.status_file()
    account_a = next(item for item in status["accounts"] if item["path"] == env.accounts.homes["A"])
    assert account_a["state"] == "exhausted"
    assert status["waiting"], "the wait is published"
    metrics = bottleneck(
        {
            "provider_accounts": {
                "availability": POOL.availability(
                    {"codex": list(env.accounts.homes.values())}, data_dir=env.accounts.data_dir
                )
            }
        }
    )
    assert metrics["code"] == "no_eligible_account", metrics
    started_while_waiting = row["jobs_started"]

    # Still out of usage: retries wait without sending anything and without using the limit.
    sent = env.dispatches.count()
    release_deferral(env)
    row = run_scan(
        env,
        until=lambda row: (
            row["status"] == "rate_limited"
            and row["updated_at"] is not None
            and env.dispatches.count() == sent
            and scan_row(env)["reasoning"].get("retry_count", 0) >= 2
        ),
    )
    assert env.dispatches.count() == sent, "nothing is sent while no eligible login has usage"
    assert row["jobs_started"] == started_while_waiting

    # The cooldown passes; the probe on A succeeds and the scan finishes this continuation.
    env.dispatches.exhausted.clear()
    env.harness.before_call = None
    env.accounts.clock.advance(61)
    release_deferral(env)
    row = run_scan(env)
    assert row["status"] == "completed", row["reasoning"]
    assert row["reasoning"]["code"] == "job_limit_reached"
    assert row["jobs_started"] == second_limit
    assert len(row["reasoning"]["continuations"]) == 1
    assert_only_entitled_dispatches(env)
    second_vulns = vulnerabilities(env)
    after = vulnerability_snapshot(second_vulns)
    for vuln_id, values in first_snapshot.items():
        assert after[vuln_id][:4] == values[:4], f"finding {vuln_id} changed by the continuation"
    second_order = canonical_order(second_vulns)
    assert [item for item in second_order if item in set(first_order)] == first_order
    units = completed_unit_keys(env)
    assert len(units) == len(set(units)), "no unit completed twice"
    assert set(first_units) <= set(units)
    for kind in ("trace", "investigate"):
        keys = env.dispatches.keys(kind)
        # Only the request refused for usage was sent again (after the cooldown).
        assert len(keys) - len(set(keys)) <= 1, keys
    assert env.dispatches.keys("discover") == ["discover"], "the finished discover unit never reran"
    second_not_started = not_started(row)
    assert second_not_started, "the new limit is reached again and the rest is listed"
    assert phase2_calls < env.dispatches.count()

    # Phase 3: continue again with room for everything; one investigation is blocked by the
    # provider (sent once, given up, never resent), and login A is switched off mid-run.
    third_limit = TOTAL_UNITS + 5
    accepted = backend("continue-scan", env.scan_id, third_limit)
    assert accepted["ok"] and accepted["result"]["kind"] == "ok", accepted
    toggled = {"done": False}

    def block_and_toggle(kind, key, login):
        if kind == "investigate" and blocked_key_holder["key"] is None:
            blocked_key_holder["key"] = key
            env.dispatches.blocked.add(key)
        if kind == "investigate" and not toggled["done"] and key != blocked_key_holder["key"]:
            toggled["done"] = True
            env.accounts.toggle("A", False)
            toggled["calls_at_toggle"] = env.dispatches.count()

    blocked_key_holder = {"key": None}
    env.harness.before_call = block_and_toggle
    env.accounts.set_runtime(ENGINE_ACCOUNT_WAIT_MAX_SECONDS="120")
    row = run_scan(env, until=waiting_and_idle, workers=1)
    assert toggled["done"], "the toggle happened mid-run"
    assert env.dispatches.count() == toggled["calls_at_toggle"], "no dispatch after login A was switched off"
    assert row["status"] == "rate_limited", row["reasoning"]
    assert "Waiting for an account with daybreak_blue" in json.dumps(row["reasoning"])

    # Waiting longer than ENGINE_ACCOUNT_WAIT_MAX_SECONDS pauses the scan (resumable, not failed).
    env.accounts.clock.advance(121)
    release_deferral(env)
    row = run_scan(env, workers=1)
    assert row["status"] == "paused", row["reasoning"]
    assert "ENGINE_ACCOUNT_WAIT_MAX_SECONDS" in row["reasoning"]["error"]
    assert len(row["reasoning"]["continuations"]) == 2, "pausing keeps the continuation history"
    assert env.dispatches.count() == toggled["calls_at_toggle"]

    # Switch A on again and resume (what PATCH /api/scans/:id {status: "pending"} does).
    env.accounts.toggle("A", True)
    env.harness.before_call = None
    resumed = backend("resume-scan", env.scan_id)
    assert resumed["ok"] and resumed["result"]["kind"] == "updated", resumed
    row = run_scan(env)
    assert row["status"] == "completed", row["reasoning"]
    assert_only_entitled_dispatches(env)
    assert env.dispatches.blocked_sent == {blocked_key_holder["key"]: 1}, "the blocked request was sent once"
    final_vulns = vulnerabilities(env)
    final = vulnerability_snapshot(final_vulns)
    for vuln_id, values in after.items():
        assert final[vuln_id][:4] == values[:4]
    final_order = canonical_order(final_vulns)
    assert [item for item in final_order if item in set(second_order)] == second_order
    units = completed_unit_keys(env)
    assert len(units) == len(set(units))
    assert "error" not in row["reasoning"], "no stale pause message on the completed scan"
    assert len(row["reasoning"]["continuations"]) == 2, "resuming keeps the continuation history"
    incomplete = (row["reasoning"] or {}).get("incomplete_units") or []
    assert not [unit for unit in incomplete if unit["status"] == "not_started"]
    # Nothing left to continue: the action is refused.
    refused = backend("continue-scan", env.scan_id, third_limit + 10)
    assert refused["ok"] and refused["result"]["kind"] == "conflict", refused


def test_continue_scan_to_completion_runs_until_no_work_remains_within_the_cap(scan_env):
    """The estimate cannot see fan-out that later units discover; running to completion does not need it."""

    env = scan_env
    row = run_scan(env)
    assert row["status"] == "completed" and row["reasoning"]["code"] == "job_limit_reached"
    assert row["jobs_started"] == FIRST_LIMIT
    preview = backend("continuation", env.scan_id)["result"]
    # Traces left unstarted lead to investigations: the remaining work is not known in advance.
    assert preview["estimate"]["remainingWork"] in ("estimated", "unknown")
    assert "not known in advance" in preview["estimate"]["note"]

    # A cap at or below the jobs already started is refused; nothing changes.
    refused = backend("continue-scan-to-completion", env.scan_id, FIRST_LIMIT)
    assert refused["ok"] and refused["result"]["kind"] == "conflict", refused
    assert "above" in refused["result"]["error"]

    # A cap below what the scan needs: it stops at the cap and can be continued again.
    cap = FIRST_LIMIT + 3
    accepted = backend("continue-scan-to-completion", env.scan_id, cap)
    assert accepted["ok"] and accepted["result"]["kind"] == "ok", accepted
    entry = accepted["result"]["continuation"]
    assert (entry["mode"], entry["max_jobs"], entry["new_limit"]) == ("run_to_completion", cap, cap)
    row = run_scan(env)
    assert row["status"] == "completed" and row["reasoning"]["code"] == "job_limit_reached"
    assert row["jobs_started"] == cap
    assert not_started(row)

    # A generous cap: the scan runs until no work remains, well below the cap.
    accepted = backend("continue-scan-to-completion", env.scan_id, 10_000)
    assert accepted["ok"] and accepted["result"]["kind"] == "ok", accepted
    row = run_scan(env)
    assert row["status"] == "completed", row["reasoning"]
    assert row["reasoning"].get("code") != "job_limit_reached"
    assert not not_started(row)
    assert row["jobs_started"] == TOTAL_UNITS
    assert row["job_limit"] == 10_000
    modes = [item.get("mode") for item in row["reasoning"]["continuations"]]
    assert modes == ["run_to_completion", "run_to_completion"]


def test_retry_failed_units_reruns_given_up_units_and_never_refused_ones(scan_env):
    """A unit given up after its retries runs again on request; a refused unit never does."""

    from open_kritt_engine.harnesses import HarnessError

    env = scan_env
    with env.db.connect() as conn:
        conn.execute("UPDATE public.scans SET job_limit = 100 WHERE id = %s", (env.scan_id,))
    failing: dict[str, str | None] = {"key": None}

    def before_call(kind, key, login):
        if kind != "investigate":
            return
        if failing["key"] is None:
            failing["key"] = key
        elif key != failing["key"] and not env.dispatches.blocked:
            env.dispatches.blocked.add(key)
        if key == failing["key"] and failing.get("active", True):
            raise HarnessError("the output did not match the schema", code="invalid_output", harness="codex")

    env.harness.before_call = before_call
    row = run_scan(env)
    assert row["status"] == "completed", row["reasoning"]
    units = {unit["status"] for unit in row["reasoning"]["incomplete_units"]}
    assert units == {"failed", "refused"}, row["reasoning"]["incomplete_units"]
    (blocked_key,) = env.dispatches.blocked
    blocked_sends = env.dispatches.blocked_sent[blocked_key]
    started = row["jobs_started"]

    preview = backend("unit-retry-preview", env.scan_id)["result"]
    assert (preview["retryable"], preview["refused"], preview["retryAllowed"]) == (1, 1, True)

    # A job limit below the jobs already started is refused; nothing changes.
    tight = backend("retry-failed-units", env.scan_id, started - 1)
    assert tight["ok"] and tight["result"]["kind"] == "conflict", tight
    assert scan_row(env)["status"] == "completed"

    failing["active"] = False
    accepted = backend("retry-failed-units", env.scan_id)
    assert accepted["ok"] and accepted["result"]["kind"] == "ok", accepted
    retry = accepted["result"]["retry"]
    assert (retry["retried_units"], retry["not_retried_refused_units"]) == (1, 1)
    assert retry["superseded_rows"] >= 1
    busy = backend("retry-failed-units", env.scan_id)
    assert busy["ok"] and busy["result"]["kind"] == "conflict"

    row = run_scan(env)
    assert row["status"] == "completed", row["reasoning"]
    # The failed unit ran again and completed; the refused unit was never sent again.
    assert [unit["status"] for unit in row["reasoning"]["incomplete_units"]] == ["refused"]
    assert env.dispatches.blocked_sent[blocked_key] == blocked_sends
    # The retried unit ran in the job slot it had (the engine counts each unit once against the limit).
    assert row["jobs_started"] == started
    assert row["reasoning"]["unit_retries"][0]["retried_units"] == 1
    nothing_left = backend("unit-retry-preview", env.scan_id)["result"]
    assert (nothing_left["retryable"], nothing_left["refused"]) == (0, 1)
    refused_only = backend("retry-failed-units", env.scan_id)
    assert refused_only["result"]["kind"] == "conflict"
    assert "never retried" in refused_only["result"]["error"]
