import pytest

from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.normalize import (
    CONTRACT_FIELDS,
    ORIGINAL_LIMIT,
    bounded_flow,
    bounded_list,
    bounded_original,
    bounded_text,
    coerce_contract_finding,
    flow_text,
    is_collectable,
    is_contract_finding,
    normalize_scan_finding,
)
from open_kritt_engine.assessments.paths import display_relative_path, parse_location, path_has_parent_reference

CATALOG = load_catalog()
KNOWN = frozenset({"CWE-89", "CWE-79"})


def contract(**overrides):
    finding = {
        "title": "SQL injection in item lookup",
        "summary": "The id parameter is concatenated into a query.",
        "finding_class": "vulnerability",
        "vulnerability_type": "SQL injection",
        "cwe": "CWE-89",
        "asvs_requirements": ["V1.2.4"],
        "file_path": "/workspace/src/items.py",
        "line": 12,
        "evidence_locations": ["src/items.py:12"],
        "explanation": "User input reaches the query string.",
        "attack_scenario": "Send a crafted id.",
        "preconditions": ["the endpoint is reachable"],
        "assumptions": [],
        "malicious_actor": "anonymous user",
        "malicious_input_example": "1 OR 1=1",
        "trigger_flow": ["src/items.py:10 handler - reads id", "src/items.py:12 handler - builds query"],
        "confidence": "high",
        "verification_needed": "none",
        "recommendation": "Use parameterized queries.",
    }
    finding.update(overrides)
    return finding


def test_contract_finding_passes_through_with_bounded_values():
    answer = contract()
    assert is_contract_finding(answer)
    finding, notes = coerce_contract_finding(answer, catalog=CATALOG)
    assert notes == []
    assert set(CONTRACT_FIELDS) <= set(finding)
    assert finding["file_path"] == "src/items.py"
    assert finding["asvs_requirements"] == ["V1.2.4"]
    assert finding["trigger_flow"] == answer["trigger_flow"]
    assert finding["confidence"] == "high"


def test_trigger_flow_keeps_array_and_string_shapes():
    as_list, _ = coerce_contract_finding(contract(trigger_flow=["a:1 x", "b:2 y", "a:1 x"]), catalog=CATALOG)
    assert as_list["trigger_flow"] == ["a:1 x", "b:2 y"]
    as_text, _ = coerce_contract_finding(contract(trigger_flow="request -> handler -> query"), catalog=CATALOG)
    assert as_text["trigger_flow"] == "request -> handler -> query"
    assert flow_text(["a", "b"]) == "a -> b"
    assert flow_text("a -> b") == "a -> b"
    assert flow_text(None) == ""
    assert bounded_flow([f"hop {index}" for index in range(80)]) == [f"hop {index}" for index in range(50)]
    assert bounded_flow(None) == ""


def test_legacy_finding_is_mapped_with_conservative_defaults():
    legacy = {
        "explanation": "The handler builds a shell command from a query parameter.",
        "file_path": "/data/jobs/metadata-7/workspace/app/run.py",
        "line": "41",
        "trigger_flow": "GET handler -> subprocess",
        "vulnerability_type": "Command injection",
        "exploitable": True,
    }
    record = normalize_scan_finding(
        {"id": 5, "scan_id": 3, "workflow_id": 9, "json_answer": legacy},
        catalog=CATALOG,
        known_cwe_ids=KNOWN,
        workflow_name="Entrypoint flows",
    )
    finding = record["finding"]
    assert record["source_kind"] == "scan_finding"
    assert (record["source_scan_id"], record["source_vulnerability_id"], record["source_workflow_id"]) == (3, 5, 9)
    assert record["source_workflow_name"] == "Entrypoint flows"
    assert finding["finding_class"] == "vulnerability"
    assert finding["cwe"] == "CWE-unknown"
    assert record["cwe_status"] == "unverified"
    assert finding["confidence"] == "medium"
    assert finding["verification_needed"] == "human"
    assert finding["file_path"] == "app/run.py"
    assert finding["line"] == 41
    assert finding["evidence_locations"] == ["app/run.py:41"]
    assert finding["title"] == "Command injection in app/run.py"
    assert finding["summary"] == legacy["explanation"]
    assert finding["malicious_input_example"] == "not applicable"
    assert finding["trigger_flow"] == "GET handler -> subprocess"
    assert finding["original"] == legacy
    assert finding["normalization_notes"][0].startswith("legacy finding")


def test_invalid_values_are_defaulted_with_notes():
    finding, notes = coerce_contract_finding(
        contract(
            finding_class="bug",
            cwe="cross-site scripting",
            asvs_requirements=["V1.2.4", "V99.1.1", "1.2.3"],
            confidence="certain",
            verification_needed="maybe",
            line=-4,
            evidence_locations=[],
        ),
        catalog=CATALOG,
    )
    assert finding["finding_class"] == "vulnerability"
    assert finding["cwe"] == "CWE-unknown"
    assert finding["asvs_requirements"] == ["V1.2.4"]
    assert finding["confidence"] == "medium"
    assert finding["verification_needed"] == "human"
    assert finding["line"] == 0
    assert finding["evidence_locations"] == ["src/items.py"]
    assert len(notes) == 3
    assert "V99.1.1" in notes[2]


def test_lenient_cwe_forms_are_normalized():
    finding, notes = coerce_contract_finding(contract(cwe="cwe-079"), catalog=CATALOG)
    assert finding["cwe"] == "CWE-79"
    assert notes == []
    finding, _ = coerce_contract_finding(contract(cwe=918), catalog=CATALOG)
    assert finding["cwe"] == "CWE-918"


def test_title_falls_back_to_summary_and_placeholder():
    finding, _ = coerce_contract_finding({"summary": "Weak hashing. More text."}, catalog=CATALOG)
    assert finding["title"] == "Weak hashing"
    finding, _ = coerce_contract_finding({}, catalog=CATALOG)
    assert finding["title"] == "Untitled finding"
    assert finding["vulnerability_type"] == "unspecified"


def test_bounded_helpers():
    assert bounded_text(None) == ""
    assert bounded_text(" a\x00b ") == "ab"
    assert bounded_text({"b": 1, "a": 2}) == '{"a": 2, "b": 1}'
    assert bounded_text("x" * 20, 10) == "xxxxxxx..."
    assert bounded_list("one") == ["one"]
    assert bounded_list(["a", "", "a", "b"], max_items=5) == ["a", "b"]
    assert bounded_list(["a", "b", "c"], max_items=2) == ["a", "b"]
    assert bounded_original({"a": 1}) == {"a": 1}
    large = bounded_original({"text": "x" * (ORIGINAL_LIMIT + 10)})
    assert large["truncated"] is True
    assert len(large["preview"]) == ORIGINAL_LIMIT // 4


def test_is_collectable_keeps_canonical_and_undeduplicated_rows():
    assert is_collectable({"dedupe_is_canonical": True})
    assert is_collectable({"dedupe_is_canonical": None})
    assert is_collectable({})
    assert not is_collectable({"dedupe_is_canonical": False})


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("src/app.py", "src/app.py"),
        ("./src/app.py", "src/app.py"),
        ("/workspace/src/app.py", "src/app.py"),
        ("/workspace", ""),
        ("/srv/data/jobs/metadata-12/workspace/src/app.py", "src/app.py"),
        ("src/app.py:42", "src/app.py"),
        ("src/app.py:42-50", "src/app.py"),
        ("file:///workspace/a/b.py", "a/b.py"),
        ("src\\win\\path.cs", "src/win/path.cs"),
        ("`src/app.py`", "src/app.py"),
        (".github/workflows/ci.yml", ".github/workflows/ci.yml"),
        ("../outside.txt", "../outside.txt"),
        ("", ""),
        (None, ""),
    ],
)
def test_display_relative_path(value, expected):
    assert display_relative_path(value) == expected


def test_parse_location_and_parent_reference():
    assert parse_location("src/app.py:4-9") == ("src/app.py", 4, 9)
    assert parse_location("src/app.py:4") == ("src/app.py", 4, 4)
    assert parse_location("src/app.py") == ("src/app.py", None, None)
    assert parse_location(5) == ("", None, None)
    assert path_has_parent_reference("a/../b")
    assert not path_has_parent_reference("a/..b")
