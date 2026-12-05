import pytest

from open_kritt_engine.schema import (
    EXTRACTOR_HELPER_FIELD,
    OutputValidationError,
    normalize_declared_keys,
    output_schema,
    validate_payload,
)


def _payload(result):
    return {EXTRACTOR_HELPER_FIELD: True, "stub": False, "stub_explanation": "", "results": [result]}


def _schema():
    return output_schema({"summary": "string", "line": "number"}, multi_output=True)


def test_trailing_whitespace_in_declared_key_is_normalized():
    rows = validate_payload(_payload({"summary ": "x", " line": 3}), _schema(), multi_output=True)
    assert rows == [{"summary": "x", "line": 3}]


def test_unknown_keys_are_still_rejected():
    with pytest.raises(OutputValidationError, match="Additional properties"):
        validate_payload(_payload({"summary": "x", "line": 3, "extra ": 1}), _schema(), multi_output=True)


def test_existing_exact_key_wins_and_duplicate_is_rejected():
    with pytest.raises(OutputValidationError, match="Additional properties"):
        validate_payload(_payload({"summary": "x", "summary ": "y", "line": 3}), _schema(), multi_output=True)


def test_top_level_keys_are_normalized_too():
    payload = {
        EXTRACTOR_HELPER_FIELD: True,
        "stub ": False,
        "stub_explanation": "",
        "results": [{"summary": "x", "line": 1}],
    }
    assert validate_payload(payload, _schema(), multi_output=True) == [{"summary": "x", "line": 1}]


def test_input_is_not_mutated():
    result = {"summary ": "x", "line": 3}
    normalize_declared_keys(_payload(result), _schema())
    assert "summary " in result


def test_non_object_values_pass_through():
    assert normalize_declared_keys("text", _schema()) == "text"
    assert normalize_declared_keys([1, 2], {"type": "array", "items": {"type": "number"}}) == [1, 2]
