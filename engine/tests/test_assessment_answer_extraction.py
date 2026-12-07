"""Every harness must accept the flat assessment answers.

Scan schemas put the answer under ``results``, ``clusters`` or ``rankings``. The
assessment validation, applicability and requirements schemas are flat, so a
harness only recognizes their answers when it checks them against the job's
own schema. These tests cover each extraction path and the harness call sites.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from jsonschema import Draft202012Validator

from open_kritt_engine import harnesses
from open_kritt_engine.assessments.requirements import applicability_schema, requirements_schema
from open_kritt_engine.assessments.validation import validation_schema
from open_kritt_engine.harnesses import (
    ClaudeHarness,
    CursorHarness,
    HarnessError,
    _extract_json,
    _extract_json_from_claude_stream,
    _extract_json_from_codex_jsonl,
    _extract_json_from_cursor_json,
    _extract_json_from_grok_json,
    _parse_json_text,
)
from open_kritt_engine.schema import EXTRACTOR_HELPER_FIELD


def _evidence() -> list[dict]:
    return [
        {
            "kind": "location",
            "path": "routes/app.js",
            "line_start": 10,
            "line_end": 12,
            "snippet": "exec('ping -c 2 ' + req.body.address)",
            "pattern": "",
            "path_glob": "",
            "expectation": "match",
            "description": "User input reaches a shell command.",
        }
    ]


def validation_answer() -> dict:
    return {
        EXTRACTOR_HELPER_FIELD: True,
        "nature": "vulnerability",
        "verdict": "confirmed",
        "verdict_reason": "evidence_verified",
        "verdict_reasoning": "The request body reaches a shell command without validation.",
        "intent_source": "not_applicable",
        "intent_question": "",
        "reachable": "yes",
        "component_affected": "not_applicable",
        "attacker_control": "full",
        "evidence": _evidence(),
        "finding_class": "vulnerability",
        "cwe": "CWE-78",
        "asvs_requirements": ["1.2.5"],
        "summary": "Command injection.",
        "preconditions": [],
        "assumptions": [],
        "verification_steps": ["Send a crafted address."],
    }


def applicability_answer() -> dict:
    return {
        EXTRACTOR_HELPER_FIELD: True,
        "technology_profile": {
            "summary": "Web application.",
            "languages": ["JavaScript"],
            "frameworks": ["Express"],
            "interfaces": ["HTML forms"],
            "data_stores": ["MySQL"],
            "identity_and_sessions": ["Cookie sessions"],
            "deployment": ["Docker Compose"],
        },
        "sections": [
            {"section_id": "V1.2", "applicability": "applicable", "rationale": "Renders HTML.", "evidence": []}
        ],
    }


def requirements_answer() -> dict:
    return {
        EXTRACTOR_HELPER_FIELD: True,
        "requirements": [
            {
                "requirement_id": "1.2.5",
                "status": "fail",
                "verification_method": "static",
                "rationale": "Shell command built from input.",
                "evidence": _evidence(),
                "related_finding_ids": [3],
            }
        ],
    }


ASSESSMENT_ANSWERS = [
    pytest.param(validation_schema, validation_answer, id="validation"),
    pytest.param(applicability_schema, applicability_answer, id="applicability"),
    pytest.param(requirements_schema, requirements_answer, id="requirements"),
]


@pytest.mark.parametrize(("schema_factory", "answer_factory"), ASSESSMENT_ANSWERS)
def test_fixtures_are_valid_answers(schema_factory, answer_factory):
    assert list(Draft202012Validator(schema_factory()).iter_errors(answer_factory())) == []


def claude_stream(*texts: str, result: str) -> str:
    events = [{"type": "system", "subtype": "init"}]
    for text in texts:
        events.append({"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}})
    events.append(
        {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "result": result,
            "usage": {"input_tokens": 100, "output_tokens": 40},
            "total_cost_usd": 0.01,
        }
    )
    return "\n".join(json.dumps(event) for event in events)


@pytest.mark.parametrize(("schema_factory", "answer_factory"), ASSESSMENT_ANSWERS)
def test_extractors_accept_flat_answers(schema_factory, answer_factory):
    answer = answer_factory()
    schema = schema_factory()
    text = json.dumps(answer)

    assert _extract_json_from_claude_stream(claude_stream("Checking.", result=text), schema=schema)[0] == answer
    assert _extract_json({"type": "result", "result": text}, schema) == answer
    assert _extract_json_from_cursor_json(json.dumps({"result": text}), schema)[0] == answer
    assert _extract_json_from_grok_json(json.dumps({"text": text, "usage": {}}), schema)[0] == answer
    assert _extract_json_from_codex_jsonl(json.dumps({"type": "agent_message", "message": text}), schema) == answer


def test_fenced_flat_answer_after_prose_is_found():
    answer = validation_answer()
    text = f"Here is my answer.\n```json\n{json.dumps(answer, indent=2)}\n```\nDone."

    assert _parse_json_text(text, validation_schema()) == answer


def test_flat_answer_without_the_marker_gets_it():
    answer = validation_answer()
    del answer[EXTRACTOR_HELPER_FIELD]

    payload = _parse_json_text(json.dumps(answer), validation_schema())

    assert payload[EXTRACTOR_HELPER_FIELD] is True


def test_flat_answer_is_not_recognized_without_its_schema():
    """Without the job's schema only the scan answer keys are recognized."""

    with pytest.raises(HarnessError):
        _extract_json_from_cursor_json(json.dumps({"result": json.dumps(validation_answer())}))


def test_json_unrelated_to_the_schema_is_not_taken_as_the_answer():
    stdout = claude_stream(result='I looked at {"file": "routes/app.js", "line": 10} and stopped.')

    with pytest.raises(HarnessError):
        _extract_json_from_claude_stream(stdout, provider="openrouter", schema=validation_schema())


def _fake_process(stdout: str, captured: dict):
    def fake(cmd, prompt, cwd, timeout, env=None):
        captured["cmd"] = cmd
        return SimpleNamespace(stdout=stdout, stderr="", returncode=0)

    return fake


def test_claude_harness_passes_the_schema_to_its_extractor(monkeypatch, tmp_path):
    answer = requirements_answer()
    captured: dict = {}
    stdout = json.dumps({"type": "result", "result": json.dumps(answer), "usage": {"input_tokens": 1}})
    monkeypatch.setattr(harnesses, "_run_process", _fake_process(stdout, captured))
    monkeypatch.setattr(harnesses, "claude_oauth_timeout_seconds", lambda *_args: 3)

    result = ClaudeHarness(timeout_seconds=5).run(
        prompt="prompt",
        schema=requirements_schema(),
        repo_dir="/tmp",
        model="claude-test",
        thinking_effort="low",
        env={
            "HOME": str(tmp_path / "home"),
            "CLAUDE_HOME": str(tmp_path / "home" / ".claude"),
            "CLAUDE_CONFIG_DIR": str(tmp_path / "home" / ".claude"),
            "OPEN_KRITT_CLAUDE_OAUTH_EXPIRES_AT_MS": "9999999999999",
        },
        allow_tools=False,
    )

    assert result.payload == answer


def test_cursor_harness_passes_the_schema_to_its_extractor(monkeypatch, tmp_path):
    answer = validation_answer()
    captured: dict = {}
    # Run the command directly instead of wrapping it in the Docker scan runner.
    monkeypatch.setattr(harnesses, "_scan_docker_command", lambda cmd, _repo_dir, _env, **_kwargs: cmd)
    stdout = json.dumps({"result": json.dumps(answer), "usage": {"input_tokens": 1}})
    monkeypatch.setattr(harnesses, "_run_process", _fake_process(stdout, captured))

    result = CursorHarness(timeout_seconds=5, model_provider="openrouter").run(
        prompt="prompt",
        schema=validation_schema(),
        repo_dir=str(tmp_path),
        model="grok-4.5",
        thinking_effort="high",
        env={"HOME": str(tmp_path / "home"), "CURSOR_AGENT_BIN": "cursor-agent"},
    )

    assert result.payload == answer
