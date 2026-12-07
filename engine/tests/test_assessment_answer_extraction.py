"""The harness must recognize flat assessment answers as the model's answer.

Scan schemas put the answer under ``results``, ``clusters`` or ``rankings``. The
assessment validation, applicability and requirements schemas are flat, so the
harness has to recognize them by the keys their own schema requires.
"""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft202012Validator

from open_kritt_engine.assessments.requirements import applicability_schema, requirements_schema
from open_kritt_engine.assessments.validation import validation_schema
from open_kritt_engine.harnesses import (
    HarnessError,
    _extract_json,
    _extract_json_from_claude_stream,
    _extract_json_from_codex_jsonl,
    _extract_json_from_cursor_json,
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
def test_claude_stream_accepts_flat_assessment_answers(schema_factory, answer_factory):
    answer = answer_factory()
    stdout = claude_stream("Checking the code.", result=json.dumps(answer))

    payload, usage = _extract_json_from_claude_stream(stdout, provider="openrouter", schema=schema_factory())

    assert payload == answer
    assert usage["usage"] == {"input_tokens": 100, "output_tokens": 40}


@pytest.mark.parametrize(("schema_factory", "answer_factory"), ASSESSMENT_ANSWERS)
def test_fenced_flat_answer_after_prose_is_found(schema_factory, answer_factory):
    answer = answer_factory()
    text = f"Here is my answer.\n```json\n{json.dumps(answer, indent=2)}\n```\nDone."

    assert _parse_json_text(text, schema_factory()) == answer


def test_flat_answer_without_the_marker_gets_it():
    answer = validation_answer()
    del answer[EXTRACTOR_HELPER_FIELD]

    payload = _parse_json_text(json.dumps(answer), validation_schema())

    assert payload[EXTRACTOR_HELPER_FIELD] is True
    assert payload["verdict"] == "confirmed"


def test_a_partly_wrong_answer_is_still_returned_for_schema_feedback():
    """The processor validates the full schema and sends specific feedback."""

    answer = validation_answer()
    del answer["verification_steps"]
    answer["verdict"] = "probably"

    payload = _parse_json_text(json.dumps(answer), validation_schema())

    assert payload["verdict"] == "probably"
    assert "verification_steps" not in payload


def test_json_unrelated_to_the_schema_is_not_taken_as_the_answer():
    stdout = claude_stream(result='I looked at {"file": "routes/app.js", "line": 10} and stopped.')

    with pytest.raises(HarnessError):
        _extract_json_from_claude_stream(stdout, provider="openrouter", schema=validation_schema())


def test_flat_answer_is_not_recognized_without_its_schema():
    """Without the job's schema only the scan answer keys are recognized."""

    with pytest.raises(HarnessError, match="required JSON object"):
        _parse_json_text(json.dumps(validation_answer()))


def test_scan_answers_are_still_recognized_with_a_schema():
    answer = {EXTRACTOR_HELPER_FIELD: True, "stub": False, "results": [{"summary": "x"}]}

    assert _parse_json_text(json.dumps(answer), validation_schema()) == answer


def test_non_stream_claude_wrapper_returns_the_flat_answer():
    answer = requirements_answer()
    wrapper = {"type": "result", "is_error": False, "result": json.dumps(answer), "usage": {}}

    assert _extract_json(wrapper, requirements_schema()) == answer


def test_wrapper_without_the_answer_is_rejected():
    wrapper = {"type": "result", "is_error": False, "result": "I could not finish.", "usage": {}}

    with pytest.raises((HarnessError, json.JSONDecodeError)):
        _extract_json(wrapper, requirements_schema())


def test_cursor_and_codex_outputs_accept_flat_answers():
    answer = applicability_answer()
    schema = applicability_schema()

    payload, _ = _extract_json_from_cursor_json(json.dumps({"result": json.dumps(answer)}), schema)
    assert payload == answer

    jsonl = json.dumps({"type": "agent_message", "message": json.dumps(answer)})
    assert _extract_json_from_codex_jsonl(jsonl, schema) == answer
