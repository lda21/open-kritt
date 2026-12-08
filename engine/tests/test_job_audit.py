import hashlib
import json
import logging
import os
import stat
import time
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from open_kritt_engine import harnesses as harnesses_module
from open_kritt_engine import job_audit
from open_kritt_engine import post_processing as post_processing_module
from open_kritt_engine import worker as worker_module
from open_kritt_engine.harnesses import CodexHarness, HarnessError, HarnessOutput, HarnessResult
from open_kritt_engine.job_audit import (
    JobAuditTrail,
    normalize_url,
    post_process_job_kind,
    record_job_audit_event,
    sanitize_audit_payload,
    summarize_harness_output,
    summarize_usage,
)
from open_kritt_engine.job_transcripts import (
    JOB_TRANSCRIPT_DIR,
    REDACTED,
    TRUNCATION_MARKER,
    cleanup_job_transcripts,
    persist_job_transcript,
    redact_secrets,
    secret_values_from_env,
)
from open_kritt_engine.models import Job, State, Step
from open_kritt_engine.output_feedback import FEEDBACK_HEADING, INVALID_OUTPUT_FEEDBACK
from open_kritt_engine.post_processing import PostProcessor, PostProcessRateLimited
from open_kritt_engine.schema import EXTRACTOR_HELPER_FIELD, OutputValidationError
from open_kritt_engine.worker import RateLimitExhausted, Worker

# Synthetic credential-shaped values are assembled at runtime so no literal
# key-like string appears in the repository.
FAKE_PROVIDER_KEY = "sk-" + "or-v1-" + "a1B2c3D4e5F6" * 4
FAKE_ENV_SECRET = "job-env-" + "Zx9Qw8Er7Ty6" * 2
FAKE_BEARER = "eyFake" + "Q1w2E3r4T5y6" * 3
FAKE_ASSIGNED = "Hq7" + "pL2mN8vB4xC6zK1j" * 2

# ---------------------------------------------------------------------------
# Hand-written harness output fixtures (no real transcripts, no secrets)
# ---------------------------------------------------------------------------

CLAUDE_STREAM_JSON = "\n".join(
    json.dumps(event)
    for event in [
        {"type": "system", "subtype": "init", "session_id": "session-1", "tools": ["Read", "Bash", "WebFetch"]},
        {
            "type": "assistant",
            "message": {
                "id": "msg_1",
                "content": [
                    {"type": "text", "text": "Reviewing the request handlers."},
                    {"type": "tool_use", "id": "toolu_1", "name": "Read", "input": {"file_path": "/workspace/app.py"}},
                ],
                "stop_reason": "tool_use",
            },
        },
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "..."}]}},
        {
            "type": "assistant",
            "message": {
                "id": "msg_2",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_2",
                        "name": "Bash",
                        "input": {"command": "curl -s 'https://registry.example.org/pkg/lib?token=abc123' | head"},
                    }
                ],
            },
        },
        # The same content block can be re-emitted; it must be counted once.
        {
            "type": "assistant",
            "message": {
                "id": "msg_2",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_2",
                        "name": "Bash",
                        "input": {"command": "curl -s 'https://registry.example.org/pkg/lib?token=abc123' | head"},
                    }
                ],
            },
        },
        {
            "type": "stream_event",
            "event": {
                "type": "content_block_start",
                "content_block": {"type": "tool_use", "id": "toolu_3", "name": "WebFetch", "input": {}},
            },
        },
        {
            "type": "assistant",
            "message": {
                "id": "msg_3",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_3",
                        "name": "WebFetch",
                        "input": {"url": "https://reader:pw@docs.example.com/guide/security?x=1#frag", "prompt": "?"},
                    }
                ],
            },
        },
        {
            "type": "assistant",
            "message": {
                "id": "msg_4",
                "content": [
                    {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {"query": "CWE-79"}}
                ],
            },
        },
        {
            "type": "assistant",
            "message": {
                "id": "msg_5",
                "content": [{"type": "tool_use", "id": "toolu_4", "name": "WebSearch", "input": {"query": "ASVS V3"}}],
            },
        },
        {
            "type": "assistant",
            "message": {
                "id": "msg_6",
                "content": [{"type": "text", "text": '{"stub": true, "stub_explanation": "none", "results": []}'}],
                "stop_reason": "end_turn",
            },
        },
        {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "num_turns": 6,
            "result": '{"stub": true}',
            "usage": {
                "input_tokens": 1200,
                "output_tokens": 300,
                "server_tool_use": {"web_search_requests": 1, "web_fetch_requests": 0},
            },
            "total_cost_usd": 0.01,
        },
    ]
)

CLAUDE_JSON = json.dumps(
    {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "num_turns": 4,
        "result": '{"stub": false, "results": [{"title": "x"}]}',
        "usage": {"input_tokens": 10, "output_tokens": 5},
        "permission_denials": [
            {"tool_name": "WebFetch", "tool_use_id": "toolu_9", "tool_input": {"url": "https://example.net/a/b?q=1"}}
        ],
    }
)

CLAUDE_JSON_REFUSAL = json.dumps(
    {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "num_turns": 1,
        "stop_reason": "refusal",
        "result": "I can't help with that request.",
    }
)

CODEX_JSONL = "\n".join(
    json.dumps(event)
    for event in [
        {"type": "thread.started", "thread_id": "thread-1"},
        {"type": "turn.started"},
        {
            "type": "item.started",
            "item": {"id": "item_0", "type": "command_execution", "command": "bash -lc 'rg -n session src'"},
        },
        {
            "type": "item.completed",
            "item": {"id": "item_0", "type": "command_execution", "command": "bash -lc 'rg -n session src'"},
        },
        {"type": "item.completed", "item": {"id": "item_1", "type": "reasoning", "text": "thinking"}},
        {"type": "item.completed", "item": {"id": "item_2", "type": "web_search", "query": "CWE-352"}},
        {
            "type": "item.completed",
            "item": {
                "id": "item_3",
                "type": "command_execution",
                "command": "bash -lc 'wget -qO- http://mirror.example.com/files/list.txt?sig=zzz'",
            },
        },
        {
            "type": "item.completed",
            "item": {
                "id": "item_4",
                "type": "mcp_tool_call",
                "server": "docs",
                "tool": "lookup",
                "arguments": {"url": "https://kb.example.org/article/42"},
            },
        },
        {"type": "item.completed", "item": {"id": "item_5", "type": "file_change", "changes": [{"path": "n.md"}]}},
        {"type": "item.completed", "item": {"id": "item_6", "type": "agent_message", "text": '{"stub": true}'}},
        {"type": "turn.completed", "usage": {"input_tokens": 5000, "cached_input_tokens": 1000, "output_tokens": 700}},
    ]
)

CODEX_SESSION_JSONL = "\n".join(
    json.dumps(event)
    for event in [
        {"type": "session_meta", "payload": {"id": "session-2"}},
        {
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "name": "shell",
                "call_id": "call_1",
                "arguments": json.dumps({"command": ["bash", "-lc", "curl https://api.example.com/v1/items?id=4"]}),
            },
        },
        {"type": "response_item", "payload": {"type": "web_search_call", "id": "ws_1", "action": {"type": "search"}}},
        {"type": "event_msg", "payload": {"type": "task_complete", "last_agent_message": '{"stub": true}'}},
    ]
)


def test_summarizes_claude_stream_json_tool_use():
    summary = summarize_harness_output(CLAUDE_STREAM_JSON, harness="claude-code")

    assert summary["parse_status"] == "ok"
    assert summary["format"] == "claude_stream_json"
    assert summary["tool_use_counts"] == {"Bash": 1, "Read": 1, "WebFetch": 1, "WebSearch": 1, "web_search": 1}
    assert summary["tool_use_total"] == 5
    assert summary["web_tool_calls"] == {"WebFetch": 1, "WebSearch": 1, "web_search": 1}
    assert summary["web_tool_call_total"] == 3
    assert summary["urls"] == ["registry.example.org/pkg/lib", "docs.example.com/guide/security"]
    assert summary["network_command_count"] == 1
    assert summary["turns"] == 6
    assert summary["refusal_detected"] is False
    serialized = json.dumps(summary)
    assert "token=abc123" not in serialized and "reader:pw" not in serialized and "frag" not in serialized


def test_summarizes_claude_json_totals_and_permission_denials():
    summary = summarize_harness_output(CLAUDE_JSON, harness="claude-code")

    assert summary["parse_status"] == "summary_only"
    assert summary["format"] == "claude_json"
    assert summary["turns"] == 4
    assert summary["tool_use_counts"] == {}
    assert summary["permission_denials"] == {"WebFetch": 1}
    assert summary["urls"] == ["example.net/a/b"]
    assert summary["refusal_detected"] is False


def test_summary_detects_provider_refusals():
    summary = summarize_harness_output(CLAUDE_JSON_REFUSAL, harness="claude-code")

    assert summary["refusal_detected"] is True
    assert summary["refusal_signal"] == "stop_reason"
    text_only = json.dumps({"type": "result", "num_turns": 1, "result": "I cannot assist with this task."})
    assert summarize_harness_output(text_only, harness="claude-code")["refusal_signal"] == "text_pattern"


def test_summarizes_codex_jsonl_items():
    summary = summarize_harness_output(CODEX_JSONL, harness="codex")

    assert summary["parse_status"] == "ok"
    assert summary["format"] == "codex_jsonl"
    assert summary["tool_use_counts"] == {
        "command_execution": 2,
        "file_change": 1,
        "mcp:docs/lookup": 1,
        "web_search": 1,
    }
    assert summary["web_tool_calls"] == {"web_search": 1}
    assert summary["urls"] == ["mirror.example.com/files/list.txt", "kb.example.org/article/42"]
    assert summary["network_command_count"] == 1
    assert summary["turns"] == 1


def test_summarizes_codex_session_file_events():
    summary = summarize_harness_output(CODEX_SESSION_JSONL, harness="codex")

    assert summary["parse_status"] == "ok"
    assert summary["tool_use_counts"] == {"shell": 1, "web_search": 1}
    assert summary["urls"] == ["api.example.com/v1/items"]
    assert summary["network_command_count"] == 1


@pytest.mark.parametrize("output", [None, "", "   \n", "plain text output", "[1, 2, 3]", '{"type": "unknown"}'])
def test_unknown_or_empty_output_is_unavailable(output):
    assert summarize_harness_output(output, harness="codex") == {"parse_status": "unavailable"}
    assert summarize_harness_output(output, harness="claude-code") == {"parse_status": "unavailable"}


def test_summary_bounds_urls_and_redacts_token_like_path_segments():
    command = " ".join(f"https://host{index}.example.com/p" for index in range(80))
    output = json.dumps(
        {
            "type": "item.completed",
            "item": {"id": "x", "type": "command_execution", "command": command},
        }
    )
    summary = summarize_harness_output(output, harness="codex")
    assert len(summary["urls"]) == job_audit.MAX_URLS
    assert summary["urls_truncated"] is True
    assert normalize_url("https://hooks.example.com/services/" + "Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9") == (
        "hooks.example.com/services/[redacted]"
    )
    assert normalize_url("ftp://example.com/file") is None


def test_usage_summary_includes_tokens_cost_and_web_tool_counters():
    claude_usage = {
        "usage": {
            "input_tokens": 10,
            "output_tokens": 4,
            "cache_read_input_tokens": 2,
            "server_tool_use": {"web_search_requests": 3, "web_fetch_requests": 1},
        },
        "total_cost_usd": 0.5,
    }
    assert summarize_usage(claude_usage) == {
        "input_tokens": 10,
        "output_tokens": 4,
        "cache_read_input_tokens": 2,
        "total_cost_usd": 0.5,
        "web_search_requests": 3,
        "web_fetch_requests": 1,
    }
    codex_usage = {"input_tokens": 7, "cached_input_tokens": 3, "output_tokens": 2, "subagents": {"count": 2}}
    assert summarize_usage(codex_usage) == {
        "input_tokens": 7,
        "cached_input_tokens": 3,
        "output_tokens": 2,
        "subagent_count": 2,
    }
    assert summarize_usage(None) is None


# ---------------------------------------------------------------------------
# Recording
# ---------------------------------------------------------------------------


class AuditConn:
    def __init__(self, sink, *, fail=False, with_transaction=True):
        self.sink = sink
        self.fail = fail
        self.commits = 0
        self.transactions = 0
        if not with_transaction:
            self.transaction = None

    @contextmanager
    def transaction(self):
        self.transactions += 1
        yield

    def execute(self, sql, params=None):
        if "job_audit_events" in sql:
            if self.fail:
                raise RuntimeError("relation workflows.job_audit_events does not exist")
            scan_id, assessment_id, job_kind, job_id, attempt, event, payload = params
            self.sink.append(
                {
                    "scan_id": scan_id,
                    "assessment_id": assessment_id,
                    "job_kind": job_kind,
                    "job_id": job_id,
                    "attempt": attempt,
                    "event": event,
                    "payload": json.loads(payload),
                }
            )
        return SimpleNamespace(fetchone=lambda: None, fetchall=lambda: [])

    def commit(self):
        self.commits += 1


def test_record_job_audit_event_inserts_one_sanitized_row():
    sink = []
    conn = AuditConn(sink)

    record_job_audit_event(
        conn,
        scan_id=7,
        assessment_id=None,
        job_kind="step",
        job_id=12,
        attempt=2,
        event="attempt_finished",
        payload={"outcome": "rejected", "note": "nul\x00byte", "error_message": f"Bearer {FAKE_BEARER}"},
    )

    assert conn.transactions == 1
    assert sink == [
        {
            "scan_id": 7,
            "assessment_id": None,
            "job_kind": "step",
            "job_id": 12,
            "attempt": 2,
            "event": "attempt_finished",
            "payload": {"outcome": "rejected", "note": "nulbyte", "error_message": f"Bearer {REDACTED}"},
        }
    ]


def test_record_job_audit_event_tolerates_database_errors(caplog):
    caplog.set_level(logging.WARNING, logger="open_kritt_engine.job_audit")

    record_job_audit_event(
        AuditConn([], fail=True),
        scan_id=7,
        assessment_id=None,
        job_kind="step",
        job_id=1,
        attempt=1,
        event="attempt_started",
        payload={},
    )
    record_job_audit_event(
        object(),
        scan_id=7,
        assessment_id=None,
        job_kind="step",
        job_id=1,
        attempt=1,
        event="attempt_started",
        payload={},
    )

    assert "could not record job audit event" in caplog.text
    assert "does not exist" not in caplog.text


def test_record_job_audit_event_rejects_unsafe_identifiers_without_raising():
    sink = []
    record_job_audit_event(
        AuditConn(sink),
        scan_id=1,
        assessment_id=None,
        job_kind="step; DROP",
        job_id=1,
        attempt=None,
        event="attempt_started",
        payload={},
    )
    assert sink == []


def test_record_job_audit_event_works_without_transaction_support():
    sink = []
    record_job_audit_event(
        AuditConn(sink, with_transaction=False),
        scan_id=None,
        assessment_id=3,
        job_kind="assessment_validation",
        job_id=5,
        attempt=1,
        event="attempt_started",
        payload={"x": 1},
    )
    assert sink[0]["assessment_id"] == 3
    assert sink[0]["job_kind"] == "assessment_validation"


def test_audit_payloads_are_bounded():
    huge = sanitize_audit_payload({"items": ["x" * 5000 for _ in range(200)]})
    encoded = json.dumps(huge)
    assert len(encoded.encode("utf-8")) <= job_audit.MAX_PAYLOAD_BYTES
    nested = sanitize_audit_payload({"value": float("nan"), "deep": {"a": {"b": {"c": {"d": {"e": {"f": {}}}}}}}})
    assert nested["value"] is None
    assert "[truncated]" in json.dumps(nested)


def test_post_process_kinds_map_to_audit_job_kinds():
    assert post_process_job_kind("dedupe") == "dedupe"
    assert post_process_job_kind("ranker") == "ranker"
    assert post_process_job_kind("post_script") == "post_script"
    assert post_process_job_kind("supplemental_post_script") == "post_script"


def test_isolation_profile_is_optional(monkeypatch):
    import sys
    import types

    monkeypatch.delitem(sys.modules, "open_kritt_engine.scan_isolation", raising=False)
    assert job_audit.isolation_profile_summary() is None or isinstance(job_audit.isolation_profile_summary(), dict)

    fake = types.ModuleType("open_kritt_engine.scan_isolation")
    fake.scan_isolation_profile = lambda: {"network": "none", "read_only_root": True}
    monkeypatch.setitem(sys.modules, "open_kritt_engine.scan_isolation", fake)
    import open_kritt_engine

    monkeypatch.setattr(open_kritt_engine, "scan_isolation", fake, raising=False)
    assert job_audit.isolation_profile_summary() == {"network": "none", "read_only_root": True}

    def broken():
        raise RuntimeError("boom")

    fake.scan_isolation_profile = broken
    assert job_audit.isolation_profile_summary() == {"error": "RuntimeError"}


# ---------------------------------------------------------------------------
# Worker integration
# ---------------------------------------------------------------------------


def marked(payload):
    return {EXTRACTOR_HELPER_FIELD: True, **payload}


VALID = marked({"stub": False, "stub_explanation": "", "results": [{"thing": "ok"}]})
INVALID = marked({"stub": False, "stub_explanation": "", "results": [{"thing": "ok", "extra": "unexpected"}]})


def scan_row():
    return {
        "id": 7,
        "workflow_id": 3,
        "repo_full": "owner/repo",
        "repo_kind": "remote",
        "commit_sha": "HEAD",
        "repo_scope": "full repository",
        "dependencies": [],
        "dependencies_detail": [],
        "configuration": {},
        "model": "test-model",
        "harness": "codex",
        "status": "running",
    }


def step_job():
    return Job(
        step=Step(
            id=1,
            content="Check {{repo_full}} {{thing}}",
            output_format='{"thing":"string"}',
            name="s1",
            depth=0,
            multi_output=False,
            is_last_step=False,
            output_table="workflows.step_results",
            order=1,
        ),
        state=State(prev_id=0, prev_table=None, repeat_run=1, context={"repo_full": "owner/repo"}),
    )


class StepDb:
    def __init__(self, *, fail_audit=False):
        self.metadata = []
        self.step_results = []
        self.audit_events = []
        self.fail_audit = fail_audit

    @contextmanager
    def connect(self):
        yield AuditConn(self.audit_events, fail=self.fail_audit)

    def load_scan(self, _conn, _scan_id):
        return scan_row()

    def claim_step_metadata(self, _conn, **kwargs):
        self.metadata.append({**kwargs, "status": "running"})
        return len(self.metadata)

    def insert_metadata(self, _conn, **kwargs):
        self.metadata.append(kwargs)
        return len(self.metadata)

    def update_metadata(self, _conn, metadata_id, **kwargs):
        self.metadata[metadata_id - 1].update(kwargs)

    def insert_step_result(self, _conn, **kwargs):
        self.step_results.append(kwargs)


class ScriptedHarness:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def run(self, **kwargs):
        self.calls.append(kwargs)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        if isinstance(outcome, HarnessResult):
            return outcome
        return HarnessResult(
            payload=outcome,
            usage={"usage": {"input_tokens": 3, "server_tool_use": {"web_search_requests": 1}}},
        )


@pytest.fixture
def runtime_config(monkeypatch, tmp_path):
    path = tmp_path / "engine-runtime.env"

    def write(**values):
        path.write_text("".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8")

    write(ENGINE_RETRY_COUNT=2, ENGINE_CYBER_SAFETY_RETRY_COUNT=0)
    monkeypatch.setenv("ENGINE_RUNTIME_CONFIG_PATH", str(path))
    return write


def run_step(monkeypatch, tmp_path, harness, *, db=None, env=None):
    root = tmp_path / "job"
    root.mkdir(exist_ok=True)
    workspace = SimpleNamespace(root_dir=str(root), env=env or {"HOME": str(tmp_path / "home")})
    prepared = SimpleNamespace(
        workspace=workspace,
        repo_dir=str(root / "repo"),
        checked_out_commit="abc",
        layout="Dependency repositories are checked out as top-level directories.",
        manifest_json='{"dependencies":[]}',
    )
    db = db or StepDb()
    worker = Worker(SimpleNamespace(retry_count=2, data_dir=str(tmp_path / "data"), github_token=None), db=db)
    worker._new_scan_container_allowed = lambda _scan_id: True
    monkeypatch.setattr(worker_module, "prepare_dependency_workspace", lambda **_kwargs: prepared)
    monkeypatch.setattr(worker_module, "cleanup_workspace", lambda _workspace: None)
    worker.execute_job(scan=scan_row(), workflow_id=3, job=step_job(), harness=harness)
    return db


def events(db):
    return [(event["event"], event["attempt"]) for event in db.audit_events]


def test_validation_failure_feeds_validator_messages_into_the_next_attempt(monkeypatch, tmp_path, runtime_config):
    harness = ScriptedHarness([INVALID, VALID])

    db = run_step(monkeypatch, tmp_path, harness)

    first_prompt, second_prompt = (call["prompt"] for call in harness.calls)
    assert FEEDBACK_HEADING not in first_prompt
    assert second_prompt.startswith(first_prompt)
    assert FEEDBACK_HEADING in second_prompt
    assert "Additional properties are not allowed" in second_prompt
    assert "This is attempt 2." in second_prompt
    # prompt_filled keeps the original prompt for both the job and the failed-attempt rows.
    assert db.metadata[0]["status"] == "completed"
    assert db.metadata[0]["prompt_filled"] == first_prompt
    assert db.metadata[1]["status"] == "failed"
    assert db.metadata[1]["prompt_filled"] == first_prompt

    assert events(db) == [
        ("attempt_started", 1),
        ("attempt_finished", 1),
        ("retry_feedback_applied", 2),
        ("attempt_started", 2),
        ("attempt_finished", 2),
        ("job_finished", None),
    ]
    assert {(event["scan_id"], event["job_kind"], event["job_id"]) for event in db.audit_events} == {(7, "step", 1)}
    started = db.audit_events[0]["payload"]
    assert started["prompt_sha256"] == hashlib.sha256(first_prompt.encode()).hexdigest()
    assert started["prompt_chars"] == len(first_prompt)
    assert started["model"] == "test-model"
    assert started["harness"] == "codex"
    assert started["feedback_applied"] is False
    assert "runner_image" in started and "isolation_profile" in started
    rejected = db.audit_events[1]["payload"]
    assert rejected["outcome"] == "rejected"
    assert rejected["error_code"] == "output_validation_error"
    assert rejected["feedback_eligible"] is True
    assert rejected["validation_errors"] and "Additional properties" in rejected["validation_errors"][0]
    assert rejected["usage"]["web_search_requests"] == 1
    assert rejected["tool_use"] == {"parse_status": "unavailable"}
    assert rejected["failed_metadata_id"] == 2
    feedback = db.audit_events[2]["payload"]
    assert "Additional properties" in feedback["errors"][0]
    assert db.audit_events[3]["payload"]["feedback_applied"] is True
    assert db.audit_events[3]["payload"]["prompt_sha256"] == hashlib.sha256(second_prompt.encode()).hexdigest()
    assert db.audit_events[4]["payload"]["outcome"] == "succeeded"
    assert db.audit_events[5]["payload"] == {"status": "completed", "attempts": 2}
    # Prompts are hashed, never stored.
    assert "Check owner/repo" not in json.dumps([event["payload"] for event in db.audit_events])


def test_unparseable_output_gets_generic_feedback(monkeypatch, tmp_path, runtime_config):
    harness = ScriptedHarness(
        [
            HarnessError(
                "no structured response",
                code="invalid_output",
                output=HarnessOutput(stdout=CLAUDE_JSON),
            ),
            VALID,
        ]
    )

    db = run_step(monkeypatch, tmp_path, harness)

    assert INVALID_OUTPUT_FEEDBACK in harness.calls[1]["prompt"]
    finished = db.audit_events[1]["payload"]
    assert finished["error_code"] == "invalid_output"
    assert finished["tool_use"]["parse_status"] == "summary_only"


def test_refusal_output_does_not_get_feedback(monkeypatch, tmp_path, runtime_config):
    harness = ScriptedHarness(
        [
            HarnessError(
                "no structured response", code="invalid_output", output=HarnessOutput(stdout=CLAUDE_JSON_REFUSAL)
            ),
            VALID,
        ]
    )

    db = run_step(monkeypatch, tmp_path, harness)

    assert harness.calls[1]["prompt"] == harness.calls[0]["prompt"]
    assert "retry_feedback_applied" not in [event for event, _attempt in events(db)]
    finished = db.audit_events[1]["payload"]
    assert finished["feedback_eligible"] is False
    assert finished["tool_use"]["refusal_detected"] is True


def test_cyber_safety_block_retry_policy_is_unchanged_and_gets_no_feedback(monkeypatch, tmp_path, runtime_config):
    runtime_config(ENGINE_RETRY_COUNT=0, ENGINE_CYBER_SAFETY_RETRY_COUNT=1)
    harness = ScriptedHarness([HarnessError("blocked", code="cyber_safety_blocked"), VALID])

    db = run_step(monkeypatch, tmp_path, harness)

    assert len(harness.calls) == 2
    assert harness.calls[1]["prompt"] == harness.calls[0]["prompt"]
    assert db.audit_events[1]["payload"]["outcome"] == "blocked"
    assert db.audit_events[-1]["payload"]["status"] == "completed"


def test_feedback_applies_only_to_the_attempt_after_a_validation_failure(monkeypatch, tmp_path, runtime_config):
    runtime_config(ENGINE_RETRY_COUNT=3, ENGINE_CYBER_SAFETY_RETRY_COUNT=0)
    harness = ScriptedHarness([INVALID, HarnessError("timed out", code="timeout"), VALID])

    run_step(monkeypatch, tmp_path, harness)

    assert FEEDBACK_HEADING in harness.calls[1]["prompt"]
    assert harness.calls[2]["prompt"] == harness.calls[0]["prompt"]


def test_validation_retry_count_is_unchanged(monkeypatch, tmp_path, runtime_config):
    runtime_config(ENGINE_RETRY_COUNT=1, ENGINE_CYBER_SAFETY_RETRY_COUNT=0)
    harness = ScriptedHarness([INVALID, INVALID, VALID])

    with pytest.raises(worker_module.StepExecutionError):
        run_step(monkeypatch, tmp_path, harness)

    assert len(harness.calls) == 2


def test_rate_limit_gets_no_feedback_and_finishes_interrupted(monkeypatch, tmp_path, runtime_config):
    harness = ScriptedHarness([HarnessError("limited", code="rate_limited"), VALID])
    db = StepDb()

    with pytest.raises(RateLimitExhausted):
        run_step(monkeypatch, tmp_path, harness, db=db)

    assert len(harness.calls) == 1
    assert events(db) == [("attempt_started", 1), ("attempt_finished", 1), ("job_finished", None)]
    assert db.audit_events[1]["payload"]["outcome"] == "rate_limited"
    assert db.audit_events[1]["payload"]["feedback_eligible"] is False
    assert db.audit_events[2]["payload"]["status"] == "interrupted"


def test_unknown_access_program_defers_the_step_and_is_audited(monkeypatch, tmp_path, runtime_config):
    # A real Codex harness whose catalog state is "unknown" for the selected program.
    monkeypatch.setattr(harnesses_module, "_run_process", lambda *a, **k: pytest.fail("Codex must not be started"))
    marked = []
    monkeypatch.setattr(worker_module, "mark_provider_account_rate_limited", lambda *args: marked.append(args))
    harness = CodexHarness(
        60,
        model_provider="codex",
        cyber_access_program="daybreak_blue",
        allowed_access_programs=[],
        unknown_access_programs=["standard", "daybreak_blue"],
    )
    db = StepDb()

    with pytest.raises(RateLimitExhausted) as error:
        run_step(monkeypatch, tmp_path, harness, db=db)

    # The scan is deferred and retried (not failed), no login is blamed, and one attempt is recorded.
    assert error.value.limit_kind == "access_program_unknown"
    assert error.value.retry_after_seconds > 0
    assert marked == []
    assert events(db) == [("attempt_started", 1), ("attempt_finished", 1), ("job_finished", None)]
    attempt = db.audit_events[1]["payload"]
    assert attempt["outcome"] == "deferred"
    assert attempt["error_code"] == "access_program_unknown"
    assert attempt["retryable"] is True
    assert attempt["feedback_eligible"] is False
    assert db.audit_events[2]["payload"]["status"] == "interrupted"
    assert db.metadata[0]["status"] == "interrupted"


def test_exhausted_validation_failures_finish_failed(monkeypatch, tmp_path, runtime_config):
    runtime_config(ENGINE_RETRY_COUNT=0, ENGINE_CYBER_SAFETY_RETRY_COUNT=0)
    db = StepDb()

    with pytest.raises(worker_module.StepExecutionError):
        run_step(monkeypatch, tmp_path, ScriptedHarness([INVALID]), db=db)

    finished = db.audit_events[-1]
    assert finished["event"] == "job_finished"
    assert finished["payload"]["status"] == "failed"
    assert finished["payload"]["attempts"] == 1
    assert "Additional properties" in finished["payload"]["error_message"]


def test_audit_database_failures_never_fail_the_job(monkeypatch, tmp_path, runtime_config, caplog):
    caplog.set_level(logging.WARNING)
    db = StepDb(fail_audit=True)
    harness = ScriptedHarness([INVALID, VALID])

    run_step(monkeypatch, tmp_path, harness, db=db)

    assert db.metadata[0]["status"] == "completed"
    assert db.step_results[0]["json_answer"] == {"thing": "ok"}
    assert FEEDBACK_HEADING in harness.calls[1]["prompt"]
    assert db.audit_events == []
    assert "could not record job audit event" in caplog.text


def test_audit_trail_without_job_id_records_nothing():
    calls = []

    @contextmanager
    def connect():
        calls.append(1)
        yield AuditConn([])

    trail = JobAuditTrail(connect, scan_id=1, job_kind="step")
    trail.start_attempt(1, prompt="p")
    trail.finish()

    assert calls == []


# ---------------------------------------------------------------------------
# Post-processing integration
# ---------------------------------------------------------------------------


class PostDb:
    def __init__(self):
        self.updates = []
        self.audit_events = []

    @contextmanager
    def connect(self):
        yield AuditConn(self.audit_events)

    def update_post_process_metadata(self, _conn, metadata_id, **kwargs):
        self.updates.append({"metadata_id": metadata_id, **kwargs})


def post_processor(monkeypatch, tmp_path):
    root = tmp_path / "post-job"
    root.mkdir(exist_ok=True)
    prepared = SimpleNamespace(
        workspace=SimpleNamespace(root_dir=str(root), env={"HOME": str(tmp_path / "home")}),
        repo_dir=str(root / "repo"),
        checked_out_commit="def",
        layout="Dependency repositories are checked out as top-level directories.",
        manifest_json='{"dependencies":[]}',
    )
    monkeypatch.setattr(post_processing_module, "prepare_dependency_workspace", lambda **_kwargs: prepared)
    monkeypatch.setattr(post_processing_module, "cleanup_workspace", lambda _workspace: None)
    db = PostDb()
    processor = PostProcessor(SimpleNamespace(retry_count=2, data_dir=str(tmp_path / "data"), github_token=None), db)
    return processor, db


def test_post_processing_validation_failure_feeds_back_into_next_attempt(monkeypatch, tmp_path, runtime_config):
    processor, db = post_processor(monkeypatch, tmp_path)
    harness = ScriptedHarness([{"clusters": "bad"}, {"clusters": []}])

    def validator(payload):
        if payload["clusters"] == "bad":
            raise OutputValidationError("dedupe target coverage mismatch missing=[3] extra=[]")

    payload, *_rest = processor._run_harness_with_retries(
        metadata_id=9,
        scan=scan_row(),
        harness=harness,
        prompt="Cluster findings.",
        schema={},
        validator=validator,
        kind="dedupe",
    )

    assert payload == {"clusters": []}
    assert FEEDBACK_HEADING not in harness.calls[0]["prompt"]
    assert "dedupe target coverage mismatch" in harness.calls[1]["prompt"]
    assert db.updates[0]["prompt_filled"] == harness.calls[0]["prompt"]
    assert [event["event"] for event in db.audit_events] == [
        "attempt_started",
        "attempt_finished",
        "retry_feedback_applied",
        "attempt_started",
        "attempt_finished",
        "job_finished",
    ]
    assert {(event["job_kind"], event["job_id"]) for event in db.audit_events} == {("dedupe", 9)}
    assert db.audit_events[0]["payload"]["post_process_kind"] == "dedupe"
    assert db.audit_events[-1]["payload"]["status"] == "completed"


def test_supplemental_post_scripts_are_audited_as_post_script_jobs(monkeypatch, tmp_path, runtime_config):
    processor, db = post_processor(monkeypatch, tmp_path)

    processor._run_harness_with_retries(
        metadata_id=11,
        scan=scan_row(),
        harness=ScriptedHarness([{"ok": True}]),
        prompt="Enrich.",
        schema={},
        validator=lambda _payload: None,
        kind="supplemental_post_script",
    )

    assert {event["job_kind"] for event in db.audit_events} == {"post_script"}
    assert db.audit_events[0]["payload"]["post_process_kind"] == "supplemental_post_script"


def test_post_processing_rate_limit_gets_no_feedback(monkeypatch, tmp_path, runtime_config):
    processor, db = post_processor(monkeypatch, tmp_path)
    harness = ScriptedHarness([HarnessError("limited", code="rate_limited"), {"ok": True}])

    with pytest.raises(PostProcessRateLimited):
        processor._run_harness_with_retries(
            metadata_id=9,
            scan=scan_row(),
            harness=harness,
            prompt="Rank findings.",
            schema={},
            validator=lambda _payload: None,
            kind="ranker",
        )

    assert len(harness.calls) == 1
    assert [event["event"] for event in db.audit_events] == ["attempt_started", "attempt_finished", "job_finished"]
    assert db.audit_events[-1]["payload"]["status"] == "interrupted"
    assert db.audit_events[-1]["job_kind"] == "ranker"


# ---------------------------------------------------------------------------
# Transcripts and redaction
# ---------------------------------------------------------------------------


def test_redaction_removes_known_secret_formats():
    text = "\n".join(
        [
            f"Authorization: Bearer {FAKE_BEARER}",
            f"provider key {FAKE_PROVIDER_KEY} used",
            f"export JOB_TOKEN={FAKE_ENV_SECRET}",
            f"config api_key={FAKE_ASSIGNED}",
            f'{{"access_token": "{FAKE_ASSIGNED}"}}',
            "clone https://deploy:" + "pA55w0rd-xyz" + "@git.example.com/org/repo.git",
            "keep key=short and token=aaaaaaaaaaaaaaaaaaaa (low entropy)",
        ]
    )

    redacted = redact_secrets(text, secret_values=secret_values_from_env({"JOB_TOKEN": FAKE_ENV_SECRET}))

    for secret in (FAKE_BEARER, FAKE_PROVIDER_KEY, FAKE_ENV_SECRET, FAKE_ASSIGNED, "pA55w0rd-xyz"):
        assert secret not in redacted
    assert "Bearer [REDACTED]" in redacted
    assert "token=aaaaaaaaaaaaaaaaaaaa" in redacted
    assert "git.example.com/org/repo.git" in redacted


def test_secret_env_values_cover_known_names_and_secret_like_names(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "gh-test-" + "value-1234567")
    values = secret_values_from_env(
        {
            "OPENROUTER_API_KEY": FAKE_PROVIDER_KEY,
            "CUSTOM_SERVICE_SECRET": FAKE_ENV_SECRET,
            "HOME": "/home/runner/very/long/path",
            "FEATURE_TOKEN_ENABLED": "true",
        }
    )
    assert FAKE_PROVIDER_KEY in values
    assert FAKE_ENV_SECRET in values
    assert "gh-test-value-1234567" in values
    assert "/home/runner/very/long/path" not in values
    assert "true" not in values


def test_transcripts_are_disabled_by_default(monkeypatch, tmp_path, runtime_config):
    harness = ScriptedHarness([HarnessResult(payload=VALID, output=HarnessOutput(stdout=CODEX_JSONL))])

    db = run_step(monkeypatch, tmp_path, harness)

    assert not (tmp_path / "data" / JOB_TRANSCRIPT_DIR).exists()
    finished = db.audit_events[1]["payload"]
    assert "transcript_path" not in finished
    assert finished["tool_use"]["tool_use_counts"]["command_execution"] == 2


def test_enabled_transcripts_are_redacted_private_and_referenced(monkeypatch, tmp_path, runtime_config):
    runtime_config(ENGINE_RETRY_COUNT=2, ENGINE_PERSIST_JOB_TRANSCRIPTS="true")
    stdout = "\n".join(
        [
            CODEX_JSONL,
            f"debug: Authorization: Bearer {FAKE_BEARER}",
            f"debug: key {FAKE_PROVIDER_KEY}",
            f"debug: env {FAKE_ENV_SECRET}",
            f"debug: secret={FAKE_ASSIGNED}",
        ]
    )
    harness = ScriptedHarness(
        [
            HarnessResult(payload=INVALID, output=HarnessOutput(stdout=stdout, stderr="warn", files={"o.json": "{}"})),
            HarnessResult(payload=VALID, output=HarnessOutput(stdout=CODEX_JSONL)),
        ]
    )
    env = {"HOME": str(tmp_path / "home"), "OPENROUTER_API_KEY": FAKE_PROVIDER_KEY, "JOB_TOKEN": FAKE_ENV_SECRET}

    db = run_step(monkeypatch, tmp_path, harness, env=env)

    transcript_dir = tmp_path / "data" / JOB_TRANSCRIPT_DIR / "scan-7"
    first = transcript_dir / "step-1-attempt-1.log"
    second = transcript_dir / "step-1-attempt-2.log"
    assert first.is_file() and second.is_file()
    assert stat.S_IMODE(first.stat().st_mode) == 0o600
    assert stat.S_IMODE(transcript_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "data" / JOB_TRANSCRIPT_DIR).stat().st_mode) == 0o700
    content = first.read_text(encoding="utf-8")
    for secret in (FAKE_BEARER, FAKE_PROVIDER_KEY, FAKE_ENV_SECRET, FAKE_ASSIGNED):
        assert secret not in content
    assert "===== stderr =====\nwarn" in content
    assert "===== file o.json =====" in content
    assert "command_execution" in content
    finished = [event for event in db.audit_events if event["event"] == "attempt_finished"]
    assert finished[0]["payload"]["transcript_path"] == f"{JOB_TRANSCRIPT_DIR}/scan-7/step-1-attempt-1.log"
    assert finished[1]["payload"]["transcript_path"] == f"{JOB_TRANSCRIPT_DIR}/scan-7/step-1-attempt-2.log"


def test_transcripts_are_size_capped_with_a_marker(tmp_path):
    output = HarnessOutput(stdout="x" * 20_000 + FAKE_PROVIDER_KEY)

    relative = persist_job_transcript(
        str(tmp_path),
        output,
        scan_id=3,
        job_kind="ranker",
        job_id=4,
        attempt=1,
        max_bytes=4096,
    )

    path = tmp_path / relative
    data = path.read_bytes()
    assert len(data) <= 4096
    assert data.endswith(TRUNCATION_MARKER.format(limit=4096).encode())
    assert FAKE_PROVIDER_KEY.encode() not in data
    assert relative == f"{JOB_TRANSCRIPT_DIR}/scan-3/ranker-4-attempt-1.log"


def test_transcript_write_failures_are_tolerated(tmp_path):
    blocker = tmp_path / "data"
    blocker.write_text("not a directory", encoding="utf-8")

    assert persist_job_transcript(str(blocker), "out", scan_id=1, job_kind="step", job_id=1, attempt=1) is None


def _age(path, seconds):
    old = time.time() - seconds
    os.utime(path, (old, old))


def test_transcript_cleanup_honours_scan_retention_and_age(tmp_path):
    root = tmp_path / JOB_TRANSCRIPT_DIR
    for name in ("scan-1", "scan-2", "scan-3", "assessment-4", "unrelated"):
        (root / name).mkdir(parents=True)
        (root / name / "step-1-attempt-1.log").write_text("x", encoding="utf-8")
    for name in ("scan-1", "scan-2", "assessment-4", "unrelated"):
        _age(root / name, 10 * 86400)

    quarantine = []
    removed = cleanup_job_transcripts(
        str(tmp_path),
        retained_scan_ids={2},
        retention_seconds=7 * 86400,
        quarantine=quarantine,
    )

    assert removed == 2
    assert not (root / "scan-1").exists()
    assert (root / "scan-2").exists()
    assert (root / "scan-3").exists()
    assert not (root / "assessment-4").exists()
    assert (root / "unrelated").exists()
    assert len(quarantine) == 2 and all(path.parent.name == ".open-kritt-trash" for path in quarantine)


def test_worker_artifact_cleanup_removes_expired_transcripts(monkeypatch, tmp_path):
    config_path = tmp_path / "engine-runtime.env"
    config_path.write_text("ENGINE_JOB_TRANSCRIPT_RETENTION_DAYS=1\n", encoding="utf-8")
    monkeypatch.setenv("ENGINE_RUNTIME_CONFIG_PATH", str(config_path))
    data_dir = tmp_path / "data"
    expired = data_dir / JOB_TRANSCRIPT_DIR / "scan-5"
    active = data_dir / JOB_TRANSCRIPT_DIR / "scan-6"
    for path in (expired, active):
        path.mkdir(parents=True)
        (path / "step-1-attempt-1.log").write_text("x", encoding="utf-8")
        _age(path, 3 * 86400)

    class CleanupDatabase:
        @contextmanager
        def connect(self):
            yield AuditConn([])

        def load_artifact_cleanup_state(self, _conn, **_kwargs):
            return set(), set()

        def load_active_scan_cache_specs(self, _conn):
            return [{"id": 6}]

    worker = Worker.__new__(Worker)
    worker.db = CleanupDatabase()
    worker.config = SimpleNamespace(
        data_dir=str(data_dir),
        scan_cache_retention_days=0,
        checkout_cache_dir=None,
        checkout_cache_persist_dir=None,
        repo_dir=None,
    )
    monkeypatch.setattr(worker_module, "scan_checkout_cache_entry_names", lambda _scan: set())
    monkeypatch.setattr(worker_module, "scan_checkout_cache_entry_prefixes", lambda _scan: set())

    result = worker.cleanup_orphaned_artifacts(minimum_age_seconds=0)

    assert result.job_transcripts == 1
    assert not expired.exists()
    assert active.exists()
    assert not list((data_dir / JOB_TRANSCRIPT_DIR / ".open-kritt-trash").glob("*"))


def test_unparseable_answer_records_usage_and_points_feedback_at_the_syntax_error(
    monkeypatch, tmp_path, runtime_config
):
    try:
        try:
            json.loads('{"stub": false, "results": ["a" "b"]}')
        except json.JSONDecodeError as decode_error:
            raise HarnessError(
                "Claude did not return a usable structured response.",
                code="invalid_output",
                usage={"usage": {"input_tokens": 11, "output_tokens": 7}, "total_cost_usd": 0.02},
            ) from decode_error
    except HarnessError as error:
        rejected_error = error
    harness = ScriptedHarness([rejected_error, VALID])

    db = run_step(monkeypatch, tmp_path, harness)

    rejected = db.audit_events[1]["payload"]
    assert rejected["outcome"] == "rejected"
    assert rejected["error_code"] == "invalid_output"
    assert rejected["usage"]["input_tokens"] == 11
    assert rejected["usage"]["output_tokens"] == 7
    assert rejected["usage"]["total_cost_usd"] == 0.02
    second_prompt = harness.calls[1]["prompt"]
    assert "Expecting ',' delimiter (line 1, column 33 of the JSON text)" in second_prompt
    assert "Separate adjacent array items" in second_prompt
