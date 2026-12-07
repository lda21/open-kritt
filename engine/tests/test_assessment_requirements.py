import pytest

from open_kritt_engine.assessments.catalog import AsvsCatalog
from open_kritt_engine.assessments.evidence import EvidenceRoot, normalize_evidence_item
from open_kritt_engine.assessments.requirements import (
    SectionDecision,
    applicability_schema,
    build_applicability_prompt,
    build_requirements_prompt,
    check_applicability_output,
    check_requirements_output,
    consolidate_requirement,
    consolidate_requirements,
    finding_requirement_ids,
    findings_by_requirement,
    human_keyword_match,
    mapped_finding_summary,
    requirements_schema,
    sections_to_assess,
)
from open_kritt_engine.assessments.schemas import AssessmentOutputError, schema_errors

HELPER = "_kritt_extractor_helper"


def raw_requirement(identifier, level=1, text=None, cwe=()):
    chapter, section, _ = identifier.lstrip("V").split(".")
    return {
        "id": identifier,
        "chapter_id": f"V{chapter}",
        "chapter_name": f"Chapter {chapter}",
        "section_id": f"V{chapter}.{section}",
        "section_name": f"Section {chapter}.{section}",
        "level": level,
        "text": text or f"Verify that requirement {identifier} holds.",
        "cwe": list(cwe),
    }


CATALOG = AsvsCatalog(
    {
        "version": "test",
        "requirements": [
            raw_requirement("V1.1.1", 1, cwe=["CWE-89"]),
            raw_requirement("V1.1.2", 2, cwe=["CWE-89"]),
            raw_requirement("V1.2.1", 1, cwe=["CWE-79"]),
            raw_requirement("V2.1.1", 1, text="Verify that the application documents its key inventory."),
            raw_requirement("V2.2.1", 3),
        ],
    }
)
PLAIN = CATALOG.requirement("V1.1.1")
KEYWORD = CATALOG.requirement("V2.1.1")


def evidence(kind="location", verified=True):
    return {
        "kind": kind,
        "path": "src/app.py" if kind == "location" else "",
        "pattern": "csrf" if kind == "search" else "",
        "verified": verified,
        "verification": {"status": "verified" if verified else "not_verified", "reason": "test"},
    }


def finding(identifier, verdict, *, cwe="CWE-89", asvs=(), canonical=True, evidence_items=None):
    return {
        "id": identifier,
        "is_canonical": canonical,
        "cwe": cwe,
        "asvs_requirements": list(asvs),
        "validation_verdict": verdict,
        "validation": {"evidence": evidence_items if evidence_items is not None else [evidence()]},
        "finding": {"summary": f"finding {identifier}", "file_path": "src/app.py", "line": 3},
    }


def model(status, method="static", items=None, rationale="reasoned", related=()):
    return {
        "status": status,
        "verification_method": method,
        "rationale": rationale,
        "evidence": items if items is not None else [evidence()],
        "related_finding_ids": list(related),
    }


def consolidate(
    requirement=PLAIN,
    *,
    section=None,
    model_result=None,
    mapped=(),
    related=(),
    reason=None,
    available=True,
    cwe_only=(),
    advisory=(),
):
    return consolidate_requirement(
        requirement,
        section_decision=section,
        model_result=model_result,
        mapped_findings=list(mapped),
        related_findings=list(related),
        not_assessed_reason=reason,
        evidence_available=available,
        cwe_mapped_ids=frozenset(cwe_only),
        advisory_findings=list(advisory),
    )


NA_SECTION = {"applicability": "not_applicable", "rationale": "no such feature", "evidence": [evidence("search")]}


# ---------------------------------------------------------------------------
# Consolidation decision table
# ---------------------------------------------------------------------------

CASES = [
    # (name, kwargs, status, decided_by, reason)
    ("confirmed mapped finding fails", {"mapped": [finding(1, "confirmed")]}, "fail", "deterministic", None),
    (
        "confirmed mapped finding beats a model pass",
        {"mapped": [finding(1, "confirmed")], "model_result": model("pass")},
        "fail",
        "deterministic",
        None,
    ),
    (
        "confirmed finding fails even when evidence is unverifiable",
        {"mapped": [finding(1, "confirmed")], "available": False},
        "fail",
        "deterministic",
        None,
    ),
    (
        "confirmed finding named by ASVS id in a not-applicable section requires review",
        {"mapped": [finding(1, "confirmed")], "section": NA_SECTION},
        "not_tested",
        "deterministic",
        "requires_review",
    ),
    (
        "confirmed finding mapped only by CWE in a not-applicable section requires review",
        {"mapped": [finding(1, "confirmed")], "section": NA_SECTION, "cwe_only": [1]},
        "not_tested",
        "deterministic",
        "requires_review",
    ),
    (
        "unresolved finding mapped only by CWE keeps a not-applicable section",
        {"mapped": [finding(1, "needs_runtime")], "section": NA_SECTION, "cwe_only": [1]},
        "not_applicable",
        "model+verified-evidence",
        None,
    ),
    (
        "CWE-only mapping still fails a requirement in an applicable section",
        {"mapped": [finding(1, "confirmed")], "cwe_only": [1]},
        "fail",
        "deterministic",
        None,
    ),
    (
        "confirmed finding related only by the model",
        {"related": [finding(2, "confirmed")], "model_result": model("not_tested", related=[2])},
        "fail",
        "model+verified-evidence",
        None,
    ),
    ("model fail with verified evidence", {"model_result": model("fail")}, "fail", "model+verified-evidence", None),
    (
        "model fail without verified evidence",
        {"model_result": model("fail", items=[evidence(verified=False)])},
        "not_tested",
        "deterministic",
        "insufficient_evidence",
    ),
    (
        "evidence workspace unreadable",
        {"model_result": model("pass"), "available": False},
        "not_tested",
        "deterministic",
        "evidence_unverifiable",
    ),
    (
        "section not applicable with verified search",
        {"section": NA_SECTION},
        "not_applicable",
        "model+verified-evidence",
        None,
    ),
    (
        "section not applicable but an open finding named by ASVS id maps here",
        {"section": NA_SECTION, "mapped": [finding(1, "needs_runtime")]},
        "not_tested",
        "deterministic",
        "requires_review",
    ),
    (
        "section not applicable and only false positives map here",
        {"section": NA_SECTION, "mapped": [finding(1, "false_positive")]},
        "not_applicable",
        "model+verified-evidence",
        None,
    ),
    (
        "section not applicable without verified search evidence",
        {"section": {**NA_SECTION, "evidence": [evidence("location"), evidence("search", verified=False)]}},
        "not_tested",
        "deterministic",
        "not_assessed",
    ),
    (
        "model not applicable with rationale and verified evidence",
        {"model_result": model("not_applicable")},
        "not_applicable",
        "model+verified-evidence",
        None,
    ),
    (
        "model not applicable without rationale",
        {"model_result": model("not_applicable", rationale="  ")},
        "not_tested",
        "deterministic",
        "insufficient_evidence",
    ),
    (
        "model not applicable without verified evidence",
        {"model_result": model("not_applicable", items=[])},
        "not_tested",
        "deterministic",
        "insufficient_evidence",
    ),
    (
        "model not applicable with an open finding",
        {"model_result": model("not_applicable"), "mapped": [finding(1, "inconclusive")]},
        "not_tested",
        "deterministic",
        "insufficient_evidence",
    ),
    ("never assessed", {"reason": "job limit reached"}, "not_tested", "deterministic", "not_assessed"),
    ("static pass with verified evidence", {"model_result": model("pass")}, "pass", "model+verified-evidence", None),
    (
        "tool pass with verified evidence",
        {"model_result": model("pass", "tool")},
        "pass",
        "model+verified-evidence",
        None,
    ),
    (
        "pass with only false-positive findings",
        {"model_result": model("pass"), "mapped": [finding(1, "false_positive")]},
        "pass",
        "model+verified-evidence",
        None,
    ),
    (
        "pass without verified evidence",
        {"model_result": model("pass", items=[evidence(verified=False)])},
        "not_tested",
        "deterministic",
        "insufficient_evidence",
    ),
    (
        "runtime pass",
        {"model_result": model("pass", "runtime")},
        "not_tested",
        "deterministic",
        "needs_runtime",
    ),
    ("human pass", {"model_result": model("pass", "human")}, "not_tested", "deterministic", "needs_human"),
    (
        "pass with an unvalidated finding",
        {"model_result": model("pass"), "mapped": [finding(1, None)]},
        "not_tested",
        "deterministic",
        "insufficient_evidence",
    ),
    (
        "pass with an inconclusive finding",
        {"model_result": model("pass"), "mapped": [finding(1, "inconclusive")]},
        "not_tested",
        "deterministic",
        "insufficient_evidence",
    ),
    (
        "pass with a needs_runtime finding",
        {"model_result": model("pass"), "mapped": [finding(1, "needs_runtime")]},
        "not_tested",
        "deterministic",
        "needs_runtime",
    ),
    (
        "pass with a needs_human finding",
        {"model_result": model("pass"), "mapped": [finding(1, "needs_human")]},
        "not_tested",
        "deterministic",
        "needs_human",
    ),
    (
        "pass with a needs_human finding the model related",
        {"model_result": model("pass", related=[4]), "related": [finding(4, "needs_human")]},
        "not_tested",
        "deterministic",
        "needs_human",
    ),
    (
        "model could not decide",
        {"model_result": model("not_tested", items=[])},
        "not_tested",
        "deterministic",
        "insufficient_evidence",
    ),
]


@pytest.mark.parametrize(("name", "kwargs", "status", "decided_by", "reason"), CASES, ids=[case[0] for case in CASES])
def test_consolidation_decision_table(name, kwargs, status, decided_by, reason):
    row = consolidate(**kwargs)
    assert (row["status"], row["decided_by"], row["reason"]) == (status, decided_by, reason)


def test_fail_from_findings_carries_their_verified_evidence_and_ids():
    row = consolidate(
        mapped=[
            finding(1, "confirmed", evidence_items=[evidence(), evidence(verified=False)]),
            finding(3, "inconclusive"),
        ],
        model_result=model("pass", related=[9]),
    )
    assert row["status"] == "fail"
    assert row["rationale"] == "confirmed finding(s) 1 violate this requirement"
    assert row["evidence"] == [{**evidence(), "finding_id": 1}]
    assert row["finding_ids"] == [1, 3, 9]
    assert row["model_status"] == "pass"


def test_not_assessed_rationale_names_the_cause():
    row = consolidate(reason="job limit reached")
    assert row["rationale"] == "not assessed: job limit reached"
    assert row["evidence"] == []
    assert consolidate()["rationale"] == "not assessed: no requirements result"


def test_insufficient_evidence_lists_every_problem():
    row = consolidate(model_result=model("pass", "static", items=[]), mapped=[finding(5, None)])
    assert row["reason"] == "insufficient_evidence"
    assert "model status pass had no verified evidence" in row["rationale"]
    assert "unresolved findings map to this requirement: 5" in row["rationale"]


def test_runtime_and_human_flags_are_recorded():
    runtime = consolidate(model_result=model("pass"), mapped=[finding(1, "needs_runtime")])
    assert runtime["needs_runtime"] is True
    assert runtime["needs_human"] is False
    human = consolidate(model_result=model("pass", "human"), mapped=[finding(2, "needs_human")])
    assert human["needs_human_sources"] == ["verification_method", "finding_verdict"]
    false_positive = consolidate(model_result=model("pass"), mapped=[finding(3, "false_positive")])
    assert false_positive["needs_runtime"] is False


def test_keyword_rule_flags_needs_human_without_blocking_a_verified_pass():
    passed = consolidate(KEYWORD, model_result=model("pass"))
    assert passed["status"] == "pass"
    assert passed["needs_human"] is True
    # "documents" is not a keyword; "inventory" is.
    assert passed["needs_human_sources"] == ["keyword_rule:inventory"]
    undecided = consolidate(KEYWORD, model_result=model("pass", items=[]))
    assert (undecided["status"], undecided["reason"]) == ("not_tested", "insufficient_evidence")
    # A result with nothing else to report falls back to the keyword rule.
    defensive = consolidate(KEYWORD, model_result={"status": None, "evidence": []})
    assert (defensive["status"], defensive["reason"]) == ("not_tested", "needs_human")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Verify that the policy is enforced.", "policy"),
        ("Verify the DOCUMENTED process.", "documented"),
        ("Verify a code review happens.", "review"),
        ("Verify that processing is bounded.", None),
        ("Verify that the previewer escapes output.", None),
        ("Verify the documentation.", "documentation"),
    ],
)
def test_human_keywords_match_whole_words_only(text, expected):
    assert human_keyword_match(text) == expected


def test_base_fields_describe_the_requirement():
    row = consolidate(model_result=model("pass"))
    assert (row["requirement_id"], row["section_id"], row["chapter_id"], row["level"]) == ("V1.1.1", "V1.1", "V1", 1)
    assert row["verification_method"] == "static"


# ---------------------------------------------------------------------------
# Mapping
# ---------------------------------------------------------------------------


def test_explicit_validated_asvs_ids_take_precedence_over_cwe_links():
    record = finding(1, "confirmed", asvs=["V1.2.1"])
    assert finding_requirement_ids(record, CATALOG, 1) == ["V1.2.1"]
    record["validation"]["asvs_requirements"] = ["V1.1.2"]
    assert finding_requirement_ids(record, CATALOG, 1) == ["V1.1.1"], "level-2 ids fall back to CWE links"
    assert finding_requirement_ids(record, CATALOG, 2) == ["V1.1.2"]
    record = finding(2, None, cwe="CWE-89")
    assert finding_requirement_ids(record, CATALOG, 2) == ["V1.1.1", "V1.1.2"]
    record["validation"]["cwe"] = "CWE-79"
    assert finding_requirement_ids(record, CATALOG, 2) == ["V1.2.1"]
    assert finding_requirement_ids(finding(3, None, cwe=None), CATALOG, 3) == []


def test_findings_by_requirement_skips_duplicates():
    grouped = findings_by_requirement(
        [finding(1, "confirmed"), finding(2, "confirmed", canonical=False), finding(3, None, cwe="CWE-79")], CATALOG, 1
    )
    assert {key: [item["id"] for item in value] for key, value in grouped.items()} == {
        "V1.1.1": [1],
        "V1.2.1": [3],
    }


def test_mapped_finding_summary_prefers_validation():
    record = finding(1, None)
    record["validation"].update(summary="validated summary", cwe="CWE-90")
    assert mapped_finding_summary(record) == {
        "id": 1,
        "summary": "validated summary",
        "verdict": "not_validated",
        "location": "src/app.py:3",
        "cwe": "CWE-90",
    }


def test_consolidate_requirements_covers_every_requirement_at_the_level():
    rows = consolidate_requirements(
        CATALOG,
        level=1,
        section_decisions={"V1.2": NA_SECTION},
        model_results={"V1.1.1": model("pass", related=[7, 99])},
        findings=[finding(7, "false_positive", cwe="CWE-1"), finding(8, "confirmed", cwe="CWE-79")],
        not_assessed_reasons={"V2.1": "stage disabled"},
        evidence_available=True,
    )
    by_id = {row["requirement_id"]: row for row in rows}
    assert list(by_id) == ["V1.1.1", "V1.2.1", "V2.1.1"]
    assert by_id["V1.1.1"]["status"] == "pass"
    assert by_id["V1.1.1"]["finding_ids"] == [7, 99]
    # Finding 8 reaches V1.2.1 only through CWE-79; the section was judged not applicable: review.
    conflict = by_id["V1.2.1"]
    assert (conflict["status"], conflict["reason"]) == ("not_tested", "requires_review")
    assert conflict["mapping_conflicts"] == [
        {"finding_id": 8, "verdict": "confirmed", "cwe": "CWE-79", "mapping": "cwe"}
    ]
    assert conflict["finding_ids"] == [8]
    assert conflict["needs_human"] is True
    assert {"mapping_conflict", "applicability_conflict"} <= set(conflict["needs_human_sources"])
    assert conflict["verification_method"] == "human" and conflict["method_source"] == "engine"
    assert by_id["V2.1.1"]["rationale"] == "not assessed: stage disabled"

    unresolved = consolidate_requirements(
        CATALOG,
        level=1,
        section_decisions={"V1.2": NA_SECTION},
        model_results={},
        findings=[finding(10, "needs_runtime", cwe="CWE-79")],
        not_assessed_reasons={},
        evidence_available=True,
    )
    kept = next(row for row in unresolved if row["requirement_id"] == "V1.2.1")
    assert kept["status"] == "not_applicable"
    assert "findings mapped only by CWE conflict with this decision and need review: 10" in kept["rationale"]

    explicit = consolidate_requirements(
        CATALOG,
        level=1,
        section_decisions={"V1.2": NA_SECTION},
        model_results={},
        findings=[finding(9, "confirmed", cwe="CWE-79", asvs=("V1.2.1",))],
        not_assessed_reasons={},
        evidence_available=True,
    )
    named = next(row for row in explicit if row["requirement_id"] == "V1.2.1")
    assert (named["status"], named["reason"]) == ("not_tested", "requires_review")
    assert named["mapping_conflicts"][0]["mapping"] == "explicit"


def test_confirmed_finding_without_verified_evidence_does_not_fail_a_requirement():
    row = consolidate(
        mapped=[finding(1, "confirmed", evidence_items=[evidence(verified=False)])], model_result=model("pass")
    )
    assert row["status"] == "not_tested" and row["reason"] == "insufficient_evidence"
    assert "unresolved findings map to this requirement: 1" in row["rationale"]


def test_confirmed_finding_through_an_advisory_link_requires_review_and_blocks_a_pass():
    row = consolidate(advisory=[finding(4, "confirmed")], model_result=model("pass"))
    assert (row["status"], row["reason"]) == ("not_tested", "requires_review")
    assert "advisory_cwe_link" in row["needs_human_sources"]
    assert row["finding_ids"] == [4]
    assert row["verification_method"] == "static" and row["method_source"] == "model"
    unresolved = consolidate(advisory=[finding(4, "needs_runtime")], model_result=model("pass"))
    assert unresolved["status"] == "pass", "unresolved findings on a broad link do not block"
    in_na_section = consolidate(advisory=[finding(4, "confirmed")], section=NA_SECTION)
    assert in_na_section["status"] == "not_applicable"
    fails = consolidate(advisory=[finding(4, "confirmed")], mapped=[finding(5, "confirmed")])
    assert fails["status"] == "fail" and fails["finding_ids"] == [4, 5]


def test_every_decided_row_records_its_verification_method():
    fail = consolidate(mapped=[finding(1, "confirmed")])
    assert (fail["verification_method"], fail["method_source"]) == ("static", "engine")
    tool = consolidate(mapped=[{**finding(1, "confirmed"), "source_kind": "tool_finding"}])
    assert tool["verification_method"] == "tool"
    not_applicable = consolidate(section=NA_SECTION)
    assert (not_applicable["verification_method"], not_applicable["method_source"]) == ("static", "engine")
    modelled = consolidate(model_result=model("not_tested", method="runtime"))
    assert (modelled["verification_method"], modelled["method_source"]) == ("runtime", "model")
    documentation = consolidate(KEYWORD, reason="job limit")
    assert (documentation["verification_method"], documentation["method_source"]) == ("human", "engine")
    unknown = consolidate(reason="job limit")
    assert (unknown["verification_method"], unknown["method_source"]) == (None, None)
    assert fail["link_policy"].startswith("asvs-5.0.0-cwe-links/")


# ---------------------------------------------------------------------------
# Applicability stage checks
# ---------------------------------------------------------------------------


def fake_verify(items, root):
    out = []
    for item in items:
        normalized = normalize_evidence_item(item)
        verified = root.available and item.get("description") != "unverified"
        status = "verified" if verified else ("unverifiable" if not root.available else "not_verified")
        out.append({**normalized, "verified": verified, "verification": {"status": status, "reason": "fake"}})
    return out


def evidence_item(kind="search", description="checked"):
    return {
        "kind": kind,
        "path": "src/app.py" if kind == "location" else "",
        "line_start": 1 if kind == "location" else 0,
        "line_end": 1 if kind == "location" else 0,
        "snippet": "import db and more" if kind == "location" else "",
        "pattern": "oauth" if kind == "search" else "",
        "path_glob": "**/*" if kind == "search" else "",
        "expectation": "no_match" if kind == "search" else "match",
        "description": description,
    }


def applicability_payload(sections):
    return {
        HELPER: True,
        "technology_profile": {
            "summary": "A web service.",
            "languages": ["Python"],
            "frameworks": [],
            "interfaces": ["HTTP"],
            "data_stores": [],
            "identity_and_sessions": [],
            "deployment": [],
        },
        "sections": sections,
    }


def section(section_id, applicability="applicable", items=None):
    return {
        "section_id": section_id,
        "applicability": applicability,
        "rationale": "because",
        "evidence": items if items is not None else [],
    }


@pytest.fixture
def root(tmp_path):
    return EvidenceRoot(tmp_path)


def test_applicability_payload_matches_schema():
    payload = applicability_payload([section("V1.1")])
    assert schema_errors(payload, applicability_schema()) == []


def test_applicability_returns_decisions_and_profile(root):
    result = check_applicability_output(
        applicability_payload(
            [section("V1.1"), section("V1.2", "not_applicable", [evidence_item()]), section("V2.1", "unknown")]
        ),
        section_ids=["V1.1", "V1.2", "V2.1"],
        evidence_root=root,
        final_attempt=False,
        verify=fake_verify,
    )
    assert result["technology_profile"]["languages"] == ["Python"]
    decisions = result["sections"]
    assert decisions["V1.1"]["applicability"] == "applicable"
    assert decisions["V1.2"]["applicability"] == "not_applicable"
    assert decisions["V1.2"]["evidence"][0]["verified"] is True
    assert decisions["V2.1"]["applicability"] == "unknown"


def test_applicability_coverage_errors_are_feedback_until_the_final_attempt(root):
    payload = applicability_payload([section("V1.1"), section("V1.1"), section("V9.9")])
    with pytest.raises(AssessmentOutputError) as raised:
        check_applicability_output(
            payload, section_ids=["V1.1", "V1.2"], evidence_root=root, final_attempt=False, verify=fake_verify
        )
    assert raised.value.errors == [
        "section V1.1 appears more than once",
        "sections[2].section_id 'V9.9' is not one of the listed sections",
        "sections missing from the response: V1.2",
    ]
    result = check_applicability_output(
        payload, section_ids=["V1.1", "V1.2"], evidence_root=root, final_attempt=True, verify=fake_verify
    )
    assert result["sections"]["V1.2"]["applicability"] == "unknown"
    assert result["sections"]["V1.2"]["note"] == "missing from the applicability response"


def test_not_applicable_needs_verified_search_evidence(root):
    payload = applicability_payload(
        [section("V1.1", "not_applicable", [evidence_item("location"), evidence_item(description="unverified")])]
    )
    with pytest.raises(AssessmentOutputError) as raised:
        check_applicability_output(
            payload, section_ids=["V1.1"], evidence_root=root, final_attempt=False, verify=fake_verify
        )
    assert "section V1.1: not_applicable needs at least one verified search evidence item" in raised.value.errors
    result = check_applicability_output(
        payload, section_ids=["V1.1"], evidence_root=root, final_attempt=True, verify=fake_verify
    )
    decision = result["sections"]["V1.1"]
    assert (decision["applicability"], decision["model_applicability"]) == ("unknown", "not_applicable")
    assert decision["note"]


def test_not_applicable_is_unknown_without_feedback_when_evidence_is_unreadable():
    payload = applicability_payload([section("V1.1", "not_applicable", [evidence_item()])])
    result = check_applicability_output(
        payload, section_ids=["V1.1"], evidence_root=EvidenceRoot(None), final_attempt=False, verify=fake_verify
    )
    assert result["sections"]["V1.1"]["applicability"] == "unknown"
    assert result["sections"]["V1.1"]["note"].startswith("evidence_unverifiable")


def test_applicability_schema_errors_always_raise(root):
    with pytest.raises(AssessmentOutputError):
        check_applicability_output(
            {HELPER: True, "sections": []}, section_ids=[], evidence_root=root, final_attempt=True, verify=fake_verify
        )


def test_sections_to_assess_orders_applicable_before_unknown_and_skips_not_applicable():
    decisions = {
        "V1.1": {"applicability": "unknown"},
        "V1.2": {"applicability": "applicable"},
        "V2.1": {"applicability": "not_applicable"},
    }
    assert [item["section_id"] for item in sections_to_assess(CATALOG, 1, decisions)] == ["V1.2", "V1.1"]
    assert [item["section_id"] for item in sections_to_assess(CATALOG, 3, None)] == ["V1.1", "V1.2", "V2.1", "V2.2"]


def test_section_decision_round_trips():
    decision = SectionDecision("V1.1", "unknown", note="n")
    assert SectionDecision.from_dict(decision.as_dict()) == decision


def test_stage_prompts_carry_their_markers_and_treat_context_as_data():
    sections = CATALOG.sections(1)
    prompt = build_applicability_prompt(
        target_context="repo at abc",
        sections=sections,
        catalog=CATALOG,
        asvs_level=1,
        deployment_context="behind a gateway",
        tool_summaries=[],
    )
    assert "Sections JSON:" in prompt
    assert "behind a gateway" in prompt
    prompt = build_requirements_prompt(
        target_context="repo at abc",
        section=sections[0],
        requirements=CATALOG.section_requirements("V1.1", 1),
        findings=[finding(1, "confirmed")],
        applicability=None,
        deployment_context="",
        tool_summaries=[],
        technology_profile=None,
    )
    assert "Requirements JSON:" in prompt
    assert '"verdict":"confirmed"' in prompt


# ---------------------------------------------------------------------------
# Requirements stage checks
# ---------------------------------------------------------------------------


def requirement_item(requirement_id, status="pass", items=None, related=(), method="static"):
    return {
        "requirement_id": requirement_id,
        "status": status,
        "verification_method": method,
        "rationale": "checked the code",
        "evidence": items if items is not None else [evidence_item("location")],
        "related_finding_ids": list(related),
    }


def test_requirements_payload_matches_schema():
    payload = {HELPER: True, "requirements": [requirement_item("V1.1.1")]}
    assert schema_errors(payload, requirements_schema()) == []


def test_requirements_results_are_keyed_and_filtered(root):
    results = check_requirements_output(
        {
            HELPER: True,
            "requirements": [requirement_item("V1.1.1", related=[3, 3]), requirement_item("V1.1.2", "not_tested", [])],
        },
        requirement_ids=["V1.1.1", "V1.1.2"],
        finding_ids={3},
        evidence_root=root,
        final_attempt=False,
        verify=fake_verify,
    )
    assert results["V1.1.1"]["related_finding_ids"] == [3]
    assert results["V1.1.1"]["evidence"][0]["verified"] is True
    assert results["V1.1.2"]["status"] == "not_tested"


def test_requirements_problems_are_feedback_then_kept_on_the_final_attempt(root):
    payload = {
        HELPER: True,
        "requirements": [
            requirement_item("V1.1.1", items=[evidence_item("location", "unverified")], related=[4]),
            requirement_item("V1.1.1"),
            requirement_item("V7.7.7"),
        ],
    }
    kwargs = {"requirement_ids": ["V1.1.1", "V1.1.2"], "finding_ids": {3}, "evidence_root": root, "verify": fake_verify}
    with pytest.raises(AssessmentOutputError) as raised:
        check_requirements_output(payload, final_attempt=False, **kwargs)
    errors = raised.value.errors
    assert "requirement V1.1.1 appears more than once" in errors
    assert "requirements[2].requirement_id 'V7.7.7' was not requested" in errors
    assert "requirements missing from the response: V1.1.2" in errors
    assert "V1.1.1.related_finding_ids contains unknown ids [4]" in errors
    assert "V1.1.1: status pass needs at least one verified evidence item" in errors
    results = check_requirements_output(payload, final_attempt=True, **kwargs)
    assert list(results) == ["V1.1.1"]
    assert results["V1.1.1"]["related_finding_ids"] == []
    assert results["V1.1.1"]["evidence"][0]["verified"] is False


def test_requirements_without_readable_evidence_are_not_feedback():
    results = check_requirements_output(
        {HELPER: True, "requirements": [requirement_item("V1.1.1")]},
        requirement_ids=["V1.1.1"],
        finding_ids=set(),
        evidence_root=EvidenceRoot(None),
        final_attempt=False,
        verify=fake_verify,
    )
    assert results["V1.1.1"]["evidence"][0]["verification"]["status"] == "unverifiable"
