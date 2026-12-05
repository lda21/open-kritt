import json

import pytest

from open_kritt_engine.harnesses import HarnessError
from open_kritt_engine.output_feedback import (
    DEFAULT_MAX_CHARS,
    FEEDBACK_HEADING,
    INVALID_OUTPUT_FEEDBACK,
    MAX_QUOTED_FRAGMENT_CHARS,
    prompt_with_validation_feedback,
    sanitize_feedback_message,
    validation_feedback_errors,
    validation_feedback_section,
)
from open_kritt_engine.schema import OutputValidationError


def test_feedback_section_lists_deduplicated_messages_with_instructions():
    section = validation_feedback_section(
        [
            "results.0: Additional properties are not allowed ('extra' was unexpected)",
            "results.0: Additional properties are not allowed ('extra' was unexpected)",
            "RESULTS.0: additional properties are not allowed ('extra' was unexpected)",
            "stub=false requires at least one result",
        ]
    )

    assert section.startswith(FEEDBACK_HEADING)
    assert section.count("Additional properties are not allowed") == 1
    assert "- stub=false requires at least one result" in section
    assert "return only one corrected JSON object" in section
    assert "JSON Schema already given above" in section
    assert len(section) <= DEFAULT_MAX_CHARS


def test_feedback_section_is_empty_without_errors():
    assert validation_feedback_section([]) == ""
    assert validation_feedback_section(["", "   ", "\x00\x07"]) == ""
    assert prompt_with_validation_feedback("original prompt", [], attempt=2) == "original prompt"


def test_feedback_section_bounds_item_count_and_reports_omitted_items():
    errors = [f"results.{index}.title: field is invalid" for index in range(25)]

    section = validation_feedback_section(errors, max_items=3)

    assert section.count("\n- results.") == 3
    assert "- (22 more validation errors omitted)" in section


@pytest.mark.parametrize("max_chars", [120, 400, 900, 2000])
def test_feedback_section_never_exceeds_max_chars(max_chars):
    errors = [f"results.{index}.summary: {'x' * 250} is not valid" for index in range(40)]

    section = validation_feedback_section(errors, max_items=40, max_chars=max_chars)

    assert 0 < len(section) <= max_chars


def test_feedback_section_keeps_a_shortened_first_message_when_it_alone_is_too_long():
    section = validation_feedback_section(["field " * 400], max_chars=700)

    assert len(section) <= 700
    assert "- field field" in section
    assert section.rstrip().endswith("JSON object.")


def test_feedback_strips_control_characters_and_truncates_quoted_fragments():
    leaked_output = "SECRET-LOOKING-MODEL-OUTPUT " * 20
    message = f"results.0.title: '{leaked_output}' is too long\x1b[31m\x00\r\nnext line"

    sanitized = sanitize_feedback_message(message)

    assert "\x1b" not in sanitized and "\x00" not in sanitized and "\n" not in sanitized
    assert leaked_output not in sanitized
    quoted = sanitized.split("'")[1]
    assert len(quoted) <= MAX_QUOTED_FRAGMENT_CHARS + len("...")
    assert "is too long" in sanitized
    assert "next line" in sanitized


def test_feedback_collapses_long_payload_reprs_from_validator_messages():
    payload_repr = repr({"results": [{"title": f"value {index}", "line": index} for index in range(30)]})
    message = f"<root>: {payload_repr} is not valid under any of the given schemas"

    sanitized = sanitize_feedback_message(message)

    assert len(sanitized) < 200
    assert sanitized.endswith("is not valid under any of the given schemas")
    assert "value 29" not in sanitized


def test_prompt_with_feedback_appends_section_after_the_original_prompt():
    prompt = "Analyze the repository.\n\nThe exact JSON Schema you must satisfy is: {...}"

    feedback_prompt = prompt_with_validation_feedback(prompt, ["results.0: 'line' is a required property"], attempt=2)

    assert feedback_prompt.startswith(prompt)
    tail = feedback_prompt[len(prompt) :]
    assert FEEDBACK_HEADING in tail
    assert "'line' is a required property" in tail
    assert "This is attempt 2." in tail


def test_validation_errors_and_json_errors_receive_feedback():
    assert validation_feedback_errors(OutputValidationError("stub=true requires a non-empty stub_explanation")) == [
        "stub=true requires a non-empty stub_explanation"
    ]
    try:
        json.loads('{"results": [1, 2,]}')
    except json.JSONDecodeError as exc:
        messages = validation_feedback_errors(exc)
    assert messages and messages[0].startswith("The final response was not valid JSON")
    assert "[1, 2,]" not in messages[0]


def test_unparseable_harness_output_receives_generic_feedback_with_decoder_position():
    try:
        try:
            json.loads("not json")
        except json.JSONDecodeError as decode_error:
            raise HarnessError("model did not return JSON", code="invalid_output") from decode_error
    except HarnessError as exc:
        messages = validation_feedback_errors(exc)

    assert messages[0] == INVALID_OUTPUT_FEEDBACK
    assert any("line 1, column 1" in message for message in messages)


@pytest.mark.parametrize(
    "code",
    [
        "cyber_safety_blocked",
        "rate_limited",
        "account_quota_limited",
        "provider_throttled",
        "provider_rejected",
        "model_process_error",
        "timeout",
        "auth_failed",
    ],
)
def test_refusals_rate_limits_and_harness_failures_receive_no_feedback(code):
    assert validation_feedback_errors(HarnessError("failed", code=code)) is None


def test_detected_refusal_receives_no_feedback_even_for_unparseable_output():
    error = HarnessError("no JSON", code="invalid_output")

    assert validation_feedback_errors(error, refusal_detected=True) is None
    assert validation_feedback_errors(OutputValidationError("x"), refusal_detected=True) is None


def test_unrelated_value_errors_receive_no_feedback():
    assert validation_feedback_errors(ValueError("unrelated")) is None
    assert validation_feedback_errors(RuntimeError("unrelated")) is None


def _claude_stream(*texts: str, result: str, usage: dict | None = None) -> str:
    events = [{"type": "system", "subtype": "init"}]
    for text in texts:
        events.append({"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}})
    events.append(
        {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "result": result,
            "usage": usage or {"input_tokens": 120, "output_tokens": 45},
            "total_cost_usd": 0.01,
        }
    )
    return "\n".join(json.dumps(event) for event in events)


def _missing_comma_answer() -> str:
    return (
        "```json\n"
        '{\n  "stub": false,\n  "stub_explanation": "",\n  "results": [\n'
        '    {"preconditions": [\n      "first"\n      "second"\n    ]}\n  ]\n}\n'
        "```"
    )


def test_feedback_reports_the_syntax_error_inside_a_fenced_final_answer():
    from open_kritt_engine.harnesses import _extract_json_from_claude_stream

    stdout = _claude_stream(
        "I will review the findings first.",
        "Now ranking.",
        _missing_comma_answer(),
        result=_missing_comma_answer(),
    )
    with pytest.raises(HarnessError) as caught:
        _extract_json_from_claude_stream(stdout, provider="openrouter")

    messages = validation_feedback_errors(caught.value)
    assert messages[0] == INVALID_OUTPUT_FEEDBACK
    decoder_message = messages[1]
    # The error inside the intended JSON answer is reported, not the one from a prose candidate.
    assert "Expecting ',' delimiter" in decoder_message
    assert "line 1, column 1 " not in decoder_message
    assert "(line 7, column 7 of the JSON text)" in decoder_message
    assert "Separate adjacent array items and object members with commas" in decoder_message
    # Raw model output is never echoed back.
    assert "second" not in decoder_message


def test_mismatched_closing_bracket_gets_a_syntax_hint():
    from open_kritt_engine.harnesses import _parse_json_text

    with pytest.raises(json.JSONDecodeError) as caught:
        _parse_json_text('Answer: {"stub": false, "results": [{"summary": "x"]}]}')

    messages = validation_feedback_errors(caught.value)
    assert "Expecting ',' delimiter" in messages[0]
    assert "matching bracket type" in messages[0]


def test_prose_only_output_still_reports_the_first_position():
    from open_kritt_engine.harnesses import _extract_json_from_claude_stream

    with pytest.raises(HarnessError) as caught:
        _extract_json_from_claude_stream(_claude_stream("Thinking.", result="I could not finish."))

    assert any("line 1, column 1 " in message for message in validation_feedback_errors(caught.value))


def test_invalid_output_error_keeps_the_usage_of_the_rejected_run():
    from open_kritt_engine.harnesses import _extract_json_from_claude_stream

    usage = {"input_tokens": 30565, "output_tokens": 24540, "cache_read_input_tokens": 174272}
    with pytest.raises(HarnessError) as caught:
        _extract_json_from_claude_stream(_claude_stream(result=_missing_comma_answer(), usage=usage))

    assert caught.value.code == "invalid_output"
    assert caught.value.usage["usage"] == usage
    assert caught.value.usage["total_cost_usd"] == 0.01
