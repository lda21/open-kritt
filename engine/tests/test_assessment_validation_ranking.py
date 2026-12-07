import json
import string

import pytest

from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.evidence import EvidenceRoot, normalize_evidence_item
from open_kritt_engine.assessments.ranking import (
    RANKING_BATCH_SIZE,
    anchor_item,
    build_ranking_prompt,
    check_ranking_output,
    merge_ranked_order,
    next_ranking_batch,
    ranking_batches_needed,
    ranking_candidates,
    ranking_item,
    ranking_schema,
)
from open_kritt_engine.assessments.schemas import AssessmentOutputError, schema_errors
from open_kritt_engine.assessments.validation import (
    DEFAULT_VERDICT_REASON,
    build_group_validation_prompt,
    build_validation_prompt,
    check_group_validation_output,
    check_validation_output,
    component_group_key,
    is_secret_finding,
    operator_context_text,
    validation_claim,
    validation_group_schema,
    validation_schema,
)

CATALOG = load_catalog()
KNOWN = frozenset({"CWE-89", "CWE-79", "CWE-798"})
HELPER = "_kritt_extractor_helper"


def record(identifier=1, **overrides):
    value = {
        "id": identifier,
        "cwe": "CWE-89",
        "finding_class": "vulnerability",
        "asvs_requirements": ["V1.2.4"],
        "is_canonical": True,
        "validation_verdict": None,
        "validation": None,
        "rank": None,
        "impact_level": None,
        "severity": None,
        "finding": {
            "title": "SQL injection in item lookup",
            "summary": "The id is concatenated into a query.",
            "finding_class": "vulnerability",
            "cwe": "CWE-89",
            "asvs_requirements": ["V1.2.4"],
            "file_path": "src/app.py",
            "line": 5,
            "evidence_locations": ["src/app.py:5"],
            "preconditions": ["endpoint reachable"],
            "assumptions": [],
            "explanation": "ORIGINAL-EXPLANATION-TEXT",
            "attack_scenario": "ORIGINAL-ATTACK-SCENARIO",
            "trigger_flow": ["src/app.py:4 handler - reads id", "src/app.py:5 handler - builds query"],
            "confidence": "high",
            "verification_needed": "none",
            "vulnerability_type": "SQL injection",
        },
    }
    value.update(overrides)
    return value


def item(description="checked"):
    return {
        "kind": "location",
        "path": "src/app.py",
        "line_start": 5,
        "line_end": 5,
        "snippet": "db.query(query_text)",
        "pattern": "",
        "path_glob": "",
        "expectation": "match",
        "description": description,
    }


def fake_verify(items, root):
    out = []
    for raw in items:
        verified = root.available and raw.get("description") != "unverified"
        status = "verified" if verified else ("unverifiable" if not root.available else "not_verified")
        out.append(
            {**normalize_evidence_item(raw), "verified": verified, "verification": {"status": status, "reason": "x"}}
        )
    return out


def payload(**overrides):
    verdict = overrides.get("verdict", "confirmed")
    value = {
        HELPER: True,
        "nature": "vulnerability",
        "verdict": "confirmed",
        "verdict_reason": DEFAULT_VERDICT_REASON.get(verdict, "evidence_verified"),
        "verdict_reasoning": "Traced the id parameter to the query.",
        "intent_source": "not_applicable",
        "intent_question": "Is this intended?" if verdict == "needs_human" else "",
        "reachable": "yes",
        "component_affected": "not_applicable",
        "attacker_control": "the id parameter",
        "evidence": [item()],
        "finding_class": "vulnerability",
        "cwe": "CWE-89",
        "asvs_requirements": ["V1.2.4"],
        "summary": "User input is concatenated into SQL.",
        "preconditions": [],
        "assumptions": [],
        "verification_steps": ["Read the handler"],
    }
    value.update(overrides)
    return value


def check(value, *, root, final=False, target=None):
    return check_validation_output(
        value,
        record=target or record(),
        catalog=CATALOG,
        known_cwe_ids=KNOWN,
        evidence_root=root,
        final_attempt=final,
        verify=fake_verify,
    )


@pytest.fixture
def root(tmp_path):
    return EvidenceRoot(tmp_path)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def test_validation_payload_matches_schema():
    assert schema_errors(payload(), validation_schema()) == []


def test_confirmed_with_verified_evidence_is_kept(root):
    result = check(payload(), root=root)
    assert result["verdict"] == "confirmed"
    assert result["model_verdict"] == "confirmed"
    assert result["downgrade_reason"] is None
    assert result["verified_evidence_count"] == 1
    assert result["cwe_status"] == "known"
    assert result["asvs_requirements"] == ["V1.2.4"]
    assert result["post_check_notes"] == []


def test_schema_errors_raise_even_on_the_final_attempt(root):
    with pytest.raises(AssessmentOutputError):
        check(payload(verdict="probably"), root=root, final=True)
    with pytest.raises(AssessmentOutputError):
        check({**payload(), "extra": 1}, root=root, final=True)


def test_unverified_confirmation_is_feedback_then_downgraded(root):
    value = payload(evidence=[item("unverified")])
    with pytest.raises(AssessmentOutputError) as raised:
        check(value, root=root)
    assert raised.value.errors[0].startswith("verdict confirmed requires at least one evidence item")
    result = check(value, root=root, final=True)
    assert result["verdict"] == "inconclusive"
    assert result["model_verdict"] == "confirmed"
    assert result["downgrade_reason"] == "confirmed verdict had no verified evidence after retries"
    assert result["post_check_notes"][-1].startswith("verdict downgraded from confirmed to inconclusive")


def test_unreadable_workspace_downgrades_without_feedback():
    result = check(payload(), root=EvidenceRoot(None))
    assert result["verdict"] == "inconclusive"
    assert result["downgrade_reason"].startswith("evidence_unverifiable")


def test_invalid_mapping_is_feedback_then_dropped_with_notes(root):
    value = payload(cwe="SQL injection", asvs_requirements=["V1.2.4", "V99.9.9", "4.2"])
    with pytest.raises(AssessmentOutputError) as raised:
        check(value, root=root)
    assert len(raised.value.errors) == 2
    result = check(value, root=root, final=True, target=record(cwe="CWE-79"))
    assert result["cwe"] == "CWE-79"
    assert result["asvs_requirements"] == ["V1.2.4"]
    assert result["post_check_notes"] == [
        "invalid cwe from the validator was dropped; kept CWE-79",
        "dropped invalid ASVS identifiers: V99.9.9, 4.2",
    ]


def test_invalid_evidence_shape_is_feedback(root):
    with pytest.raises(AssessmentOutputError) as raised:
        check(payload(verdict="false_positive", evidence=[{**item(), "line_start": 0}]), root=root)
    assert "evidence[0]: line_start must be >= 1 and line_end >= line_start" in raised.value.errors


def test_unresolved_verdicts_do_not_need_evidence(root):
    for verdict in ("needs_runtime", "needs_human", "inconclusive"):
        result = check(payload(verdict=verdict, evidence=[]), root=root)
        assert result["verdict"] == verdict
        assert result["verdict_reason"] == DEFAULT_VERDICT_REASON[verdict]


def test_rejection_without_verified_evidence_is_feedback_then_insufficient_evidence(root):
    value = payload(verdict="false_positive", verdict_reason="control_present", evidence=[])
    with pytest.raises(AssessmentOutputError) as raised:
        check(value, root=root)
    assert raised.value.errors[0].startswith("verdict false_positive requires at least one evidence item")
    result = check(value, root=root, final=True)
    assert result["verdict"] == "inconclusive"
    assert result["verdict_reason"] == "insufficient_evidence"
    assert result["model_verdict"] == "false_positive" and result["model_verdict_reason"] == "control_present"
    assert result["downgrade_reason"] == "false_positive verdict had no verified evidence after retries"
    evidenced = check(payload(verdict="false_positive", verdict_reason="control_present"), root=root)
    assert evidenced["verdict"] == "false_positive" and evidenced["verdict_reason"] == "control_present"
    unreadable = check(value, root=EvidenceRoot(None))
    assert unreadable["verdict"] == "inconclusive"
    assert unreadable["downgrade_reason"].startswith("evidence_unverifiable")


def test_verdict_reason_must_fit_the_verdict(root):
    value = payload(verdict="needs_runtime", verdict_reason="intended_design")
    with pytest.raises(AssessmentOutputError) as raised:
        check(value, root=root)
    assert raised.value.errors == [
        "verdict_reason intended_design does not fit verdict needs_runtime; use one of: "
        "runtime_configuration, runtime_behaviour"
    ]
    result = check(value, root=root, final=True)
    assert result["verdict"] == "needs_runtime" and result["verdict_reason"] == "runtime_behaviour"
    assert "recorded runtime_behaviour" in result["post_check_notes"][-1]


def test_inferred_intended_design_goes_to_a_human_with_a_question(root):
    value = payload(
        verdict="false_positive",
        verdict_reason="intended_design",
        intent_source="inferred",
        intent_question="Are all signed-in users meant to read every record?",
    )
    with pytest.raises(AssessmentOutputError) as raised:
        check(value, root=root)
    assert "needs a documented intent" in raised.value.errors[0]
    result = check(value, root=root, final=True)
    assert result["verdict"] == "needs_human"
    assert result["verdict_reason"] == "intent_undocumented"
    assert result["intent_question"] == "Are all signed-in users meant to read every record?"
    documented = check({**value, "intent_source": "operator_context"}, root=root)
    assert documented["verdict"] == "false_positive" and documented["verdict_reason"] == "intended_design"
    assert documented["intent_source"] == "operator_context"


def test_needs_human_requires_a_question(root):
    value = payload(verdict="needs_human", verdict_reason="business_rule", intent_question="")
    with pytest.raises(AssessmentOutputError) as raised:
        check(value, root=root)
    assert raised.value.errors == [
        "verdict needs_human requires intent_question: the question a reviewer should answer"
    ]
    result = check(value, root=root, final=True)
    assert result["intent_question"].startswith("Is the behaviour described in")


def test_confirmed_defect_without_security_effect_is_a_contradiction(root):
    value = payload(nature="no_security_effect")
    with pytest.raises(AssessmentOutputError) as raised:
        check(value, root=root)
    assert raised.value.errors[0].startswith("verdict confirmed contradicts nature no_security_effect")
    result = check(value, root=root, final=True)
    assert result["verdict"] == "inconclusive" and result["verdict_reason"] == "contradictory_evidence"
    rejected = check(
        payload(verdict="false_positive", verdict_reason="no_security_effect", nature="no_security_effect"), root=root
    )
    assert rejected["verdict"] == "false_positive" and rejected["nature"] == "no_security_effect"


def test_nature_is_recorded_separately_from_the_verdict(root):
    unreachable = check(
        payload(nature="unreachable_functionality", verdict="false_positive", verdict_reason="not_reachable"), root=root
    )
    assert (unreachable["nature"], unreachable["verdict"], unreachable["verdict_reason"]) == (
        "unreachable_functionality",
        "false_positive",
        "not_reachable",
    )
    affected = check(component_payload(verdict="confirmed", nature="affected_component"), root=root)
    assert (affected["nature"], affected["verdict"], affected["reachable"]) == ("affected_component", "confirmed", "no")


def test_validation_prompt_carries_the_attacker_model_and_reason_rules():
    prompt = build_validation_prompt(
        target_context="t", record=record(), catalog=CATALOG, asvs_level=2, attacker_model="Only signed-in staff."
    )
    assert "Attacker model" in prompt and "Only signed-in staff." in prompt
    assert "Low impact, low likelihood or low severity is never a reason to reject a finding" in prompt
    assert "`intent_undocumented`" in prompt
    default = build_validation_prompt(target_context="t", record=record(), catalog=CATALOG, asvs_level=2)
    assert "No attacker model was configured" in default


def test_secret_findings_have_secret_like_tokens_masked(root):
    alphabet = string.ascii_letters + string.digits
    token = "".join(alphabet[(index * 11) % len(alphabet)] for index in range(32))
    secret_record = record(cwe="CWE-798")
    result = check(payload(summary=f"The key {token} is hard-coded.", cwe="CWE-798"), root=root, target=secret_record)
    assert token not in json.dumps(result)
    assert is_secret_finding(secret_record)
    plain = check(payload(summary=f"Token {token} appears."), root=root)
    assert token in plain["summary"]


def test_claim_omits_the_original_reasoning():
    claim = validation_claim(record())
    assert set(claim) == {
        "title",
        "summary",
        "finding_class",
        "cwe",
        "asvs_requirements",
        "file_path",
        "line",
        "evidence_locations",
        "preconditions",
        "assumptions",
    }
    prompt = build_validation_prompt(target_context="repo at abc", record=record(), catalog=CATALOG, asvs_level=2)
    assert "Claim JSON:" in prompt
    assert "ORIGINAL-EXPLANATION-TEXT" not in prompt
    assert "ORIGINAL-ATTACK-SCENARIO" not in prompt
    assert "builds query" not in prompt
    assert "V1.2.4" in prompt


def test_prompt_guidance_depends_on_class_and_secret_status():
    component = record(finding_class="vulnerable_component", cwe="CWE-1395")
    prompt = build_validation_prompt(target_context="t", record=component, catalog=CATALOG, asvs_level=1)
    assert "third-party component" in prompt
    secret = record(cwe="CWE-798", finding_class="insecure_configuration")
    prompt = build_validation_prompt(target_context="t", record=secret, catalog=CATALOG, asvs_level=1)
    assert "Never reproduce the credential value" in prompt


def component_record():
    return record(finding_class="vulnerable_component", cwe="CWE-1395")


def component_payload(**overrides):
    values = {
        "verdict": "false_positive",
        "reachable": "no",
        "component_affected": "yes",
        "finding_class": "vulnerable_component",
        "cwe": "CWE-1395",
    }
    values.update(overrides)
    return payload(**values)


def test_shipped_affected_component_called_false_positive_is_feedback(root):
    with pytest.raises(AssessmentOutputError) as raised:
        check(component_payload(), root=root, target=component_record())
    assert any("contradicts component_affected yes" in error for error in raised.value.errors)


def test_shipped_affected_component_is_kept_as_confirmed_on_the_final_attempt(root):
    result = check(component_payload(), root=root, final=True, target=component_record())
    assert result["verdict"] == "confirmed"
    assert result["model_verdict"] == "false_positive"
    assert result["reachable"] == "no"
    assert result["component_affected"] == "yes"
    assert result["downgrade_reason"] is None
    assert result["post_check_notes"][-1].startswith("verdict changed from false_positive to confirmed")


def test_shipped_affected_component_without_verified_evidence_is_inconclusive(root):
    value = component_payload(evidence=[item("unverified")], reachable="yes")
    result = check(value, root=root, final=True, target=component_record())
    assert result["verdict"] == "inconclusive"
    assert result["reachable"] == "unknown"
    assert result["downgrade_reason"].startswith("component_affected yes contradicted false_positive")


def test_component_false_positive_is_kept_when_the_affected_version_does_not_ship(root):
    for affected in ("no", "unknown"):
        result = check(component_payload(component_affected=affected), root=root, target=component_record())
        assert result["verdict"] == "false_positive"
        assert result["post_check_notes"] == []


def test_component_rule_only_applies_to_component_claims(root):
    value = payload(verdict="false_positive", component_affected="yes")
    assert check(value, root=root)["verdict"] == "false_positive"


def test_component_rule_applies_when_the_validator_reclassifies_the_claim(root):
    with pytest.raises(AssessmentOutputError):
        check(component_payload(), root=root)


def test_component_guidance_separates_presence_from_reachability():
    prompt = build_validation_prompt(target_context="t", record=component_record(), catalog=CATALOG, asvs_level=1)
    assert "`component_affected`" in prompt
    assert "return `confirmed` with `reachable: no`" in prompt
    assert "the path is unreachable, the affected component version does not ship" in prompt


def test_validation_prompt_includes_operator_context_and_the_security_impact_test():
    prompt = build_validation_prompt(
        target_context="t",
        record=record(),
        catalog=CATALOG,
        asvs_level=1,
        deployment_context="The admin console is served only on the internal operator network.",
    )
    assert "served only on the internal operator network" in prompt
    assert "never proves that a control exists" in prompt
    assert "Security impact test:" in prompt
    assert "(none)" in build_validation_prompt(target_context="t", record=record(), catalog=CATALOG, asvs_level=1)


def test_operator_context_is_bounded():
    text = operator_context_text("x" * 50_000)
    assert len(text) < 21_000


def advisory(identifier, name="example-parser", path="package.json"):
    value = record(identifier, finding_class="vulnerable_component", cwe="CWE-1395", source_kind="tool_finding")
    value["finding"] = {
        **value["finding"],
        "title": f"Vulnerable dependency {name}: GHSA-{identifier}",
        "file_path": path,
        "finding_class": "vulnerable_component",
        "original": {"component": name, "version": "<2.0.0", "ecosystem": "npm"},
    }
    return value


def group_answer(*ids, **overrides):
    fields = {key: value for key, value in component_payload(verdict="confirmed").items() if key != HELPER}
    fields.update(overrides)
    return {HELPER: True, "results": [{"id": identifier, **fields} for identifier in ids]}


def check_group(value, records, *, root, final=False):
    return check_group_validation_output(
        value,
        records=records,
        catalog=CATALOG,
        known_cwe_ids=KNOWN,
        evidence_root=root,
        final_attempt=final,
        verify=fake_verify,
    )


def test_component_group_key_covers_tool_advisories_only():
    assert component_group_key(advisory(1)) == ("npm", "example-parser", "package.json")
    assert component_group_key(advisory(2, path="web/package.json"))[2] == "web/package.json"
    assert component_group_key(component_record()) is None
    assert component_group_key(record(source_kind="tool_finding")) is None


def test_group_answer_matches_schema_and_returns_one_result_per_claim(root):
    answer = group_answer(1, 2)
    assert schema_errors(answer, validation_group_schema()) == []
    results = check_group(answer, [advisory(1), advisory(2)], root=root)
    assert sorted(results) == [1, 2]
    assert {result["verdict"] for result in results.values()} == {"confirmed"}


def test_group_answer_with_missing_unknown_or_repeated_ids_is_feedback(root):
    records = [advisory(1), advisory(2)]
    with pytest.raises(AssessmentOutputError) as raised:
        check_group(group_answer(1, 1, 9), records, root=root)
    errors = " ".join(raised.value.errors)
    assert "id 9, which is not one of the claims" in errors
    assert "id 1 has more than one result" in errors
    assert "results are missing for ids [2]" in errors


def test_group_answer_keeps_complete_results_after_the_last_attempt(root):
    results = check_group(group_answer(1), [advisory(1), advisory(2)], root=root, final=True)
    assert sorted(results) == [1]
    with pytest.raises(AssessmentOutputError):
        check_group(group_answer(9), [advisory(1)], root=root, final=True)


def test_group_item_checks_are_prefixed_with_the_finding_id(root):
    answer = group_answer(1, 2)
    answer["results"][1].update(
        verdict="false_positive", verdict_reason="component_not_affected", component_affected="yes"
    )
    with pytest.raises(AssessmentOutputError) as raised:
        check_group(answer, [advisory(1), advisory(2)], root=root)
    assert raised.value.errors[0].startswith("id 2: verdict false_positive contradicts component_affected yes")
    results = check_group(answer, [advisory(1), advisory(2)], root=root, final=True)
    assert results[2]["verdict"] == "confirmed" and results[2]["model_verdict"] == "false_positive"


def test_group_prompt_lists_each_claim_with_its_id():
    prompt = build_group_validation_prompt(
        target_context="t", records=[advisory(1), advisory(2)], catalog=CATALOG, asvs_level=2
    )
    claims = json.loads(prompt.split("Claims JSON:", 1)[1].strip().split("\n", 1)[0])
    assert [claim["id"] for claim in claims] == [1, 2]
    assert "exactly one entry in `results` per claim" in prompt
    assert "`component_affected`" in prompt
    assert "Claim JSON:" not in prompt


# ---------------------------------------------------------------------------
# Ranking
# ---------------------------------------------------------------------------


def ranking(identifier, rank, impact="high"):
    return {
        "id": identifier,
        "rank": rank,
        "impact_level": impact,
        "finding_class": "vulnerability",
        "exploitability": "likely",
        "attack_vector": "network",
        "privileges_required": "none",
        "user_interaction": "none",
        "confidentiality_impact": "high",
        "integrity_impact": "low",
        "availability_impact": "none",
        "preconditions": [],
        "reasoning": "reachable",
        "root_bug": "string-built query",
        "summary": "summary",
    }


def ranker_payload(rankings):
    return {HELPER: True, "rankings": rankings}


def test_ranking_candidates_skip_duplicates_and_false_positives():
    records = [
        record(3),
        record(1, is_canonical=False),
        record(2, validation_verdict="false_positive"),
        record(4, validation_verdict="inconclusive"),
    ]
    assert [item["id"] for item in ranking_candidates(records)] == [3, 4]


def test_next_batch_returns_anchors_in_rank_order_and_bounded_targets():
    records = [record(identifier) for identifier in range(1, 8)]
    records[4]["rank"] = 2
    records[5]["rank"] = 1
    anchors, targets = next_ranking_batch(records, batch_size=3)
    assert [item["id"] for item in anchors] == [6, 5]
    assert [item["id"] for item in targets] == [1, 2, 3]
    assert ranking_batches_needed(records, batch_size=3) == 2
    assert ranking_batches_needed(records) == 1
    assert RANKING_BATCH_SIZE == 20


def test_ranking_item_prefers_validated_values():
    value = record(
        validation_verdict="confirmed",
        validation={"summary": "validated", "cwe": "CWE-564", "reachable": "yes", "verdict_reasoning": "traced"},
    )
    item_value = ranking_item(value)
    assert item_value["summary"] == "validated"
    assert item_value["cwe"] == "CWE-564"
    assert item_value["explanation"] == "traced"
    assert item_value["exploitable"] == "independent validation verdict: confirmed; reachable: yes"
    assert item_value["trigger_flow"] == "src/app.py:4 handler - reads id -> src/app.py:5 handler - builds query"
    assert ranking_item(record())["exploitable"] == "not independently validated"
    component = record(
        finding_class="vulnerable_component",
        validation_verdict="confirmed",
        validation={"reachable": "no", "component_affected": "yes"},
    )
    assert ranking_item(component)["exploitable"] == (
        "independent validation verdict: confirmed; reachable: no; affected component version ships: yes"
    )
    anchor = anchor_item(record(impact_level="high", severity={"root_bug": "query building"}))
    assert (anchor["impact_level"], anchor["root_bug"]) == ("high", "query building")


def test_ranking_prompt_uses_the_neutral_ranker_contract():
    prompt = build_ranking_prompt(
        target_context="repo at abc",
        ranker_text="",
        anchors=[record(9, rank=1, impact_level="high")],
        targets=[record(1)],
    )
    assert "Target findings JSON:" in prompt
    assert ranking_schema()["required"] == [HELPER, "rankings"]


def test_merge_places_targets_at_their_positions_and_keeps_anchor_order():
    merged = merge_ranked_order([{"id": 1, "rank": 1}, {"id": 2, "rank": 3}], [10, 11])
    assert [identifier for identifier, _ in merged] == [1, 10, 2, 11]
    merged = merge_ranked_order([{"id": 3, "rank": 4}], [10, 11, 12])
    assert [identifier for identifier, _ in merged] == [10, 11, 12, 3]
    assert [identifier for identifier, _ in merge_ranked_order([], [5, 6])] == [5, 6]


def test_check_ranking_output_returns_consecutive_ranks_for_anchors_and_targets():
    anchors = [record(10, rank=1, impact_level="critical"), record(11, rank=2, impact_level="medium")]
    targets = [record(1), record(2)]
    updates = check_ranking_output(
        ranker_payload([ranking(2, 4, "low"), ranking(1, 2)]),
        anchors=anchors,
        targets=targets,
        ranker={"id": 7, "name": "Neutral"},
    )
    assert [(update["id"], update["rank"]) for update in updates] == [(10, 1), (1, 2), (11, 3), (2, 4)]
    assert set(updates[0]) == {"id", "rank"}
    target = updates[1]
    assert target["impact_level"] == "high"
    assert target["severity"]["ranker_mode"] == "neutral"
    assert target["severity"]["ranker_id"] == 7
    assert target["severity"]["requested_rank"] == 2
    assert target["severity"]["root_bug"] == "string-built query"


def test_rank_outside_the_merged_list_is_rejected():
    with pytest.raises(AssessmentOutputError) as raised:
        check_ranking_output(
            ranker_payload([ranking(1, 1), ranking(2, 4)]), anchors=[record(10, rank=1)], targets=[record(1), record(2)]
        )
    assert raised.value.errors == ["rankings[1].rank 4 for id 2 is outside 1..3"]


@pytest.mark.parametrize(
    "rankings",
    [
        [ranking(1, 1)],
        [ranking(1, 1), ranking(2, 1)],
        [ranking(1, 1), ranking(2, 2), ranking(10, 3)],
        [ranking(1, 0), ranking(2, 2)],
        [{**ranking(1, 1), "impact_level": "severe"}, ranking(2, 2)],
    ],
)
def test_ranker_validation_errors_become_feedback(rankings):
    with pytest.raises(AssessmentOutputError) as raised:
        check_ranking_output(ranker_payload(rankings), anchors=[record(10, rank=1)], targets=[record(1), record(2)])
    assert raised.value.errors
