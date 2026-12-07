"""Evidence-based severity ranking (ranker scoring cvss4_evidence) with synthetic findings."""

import pytest

from open_kritt_engine.assessments.evidence import EvidenceRoot
from open_kritt_engine.assessments.processor import assessment_configuration
from open_kritt_engine.assessments.schemas import AssessmentOutputError, schema_errors
from open_kritt_engine.assessments.severity import (
    build_evidence_ranking_prompt,
    check_evidence_ranking_output,
    evidence_ranking_schema,
    is_evidence_scoring,
    target_item,
)

HELPER = "_kritt_extractor_helper"
METRICS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
RANKER = {"id": 9, "name": "Neutral application security severity v2", "content": "rubric", "scoring": "cvss4_evidence"}


def record(identifier, *, cwe="CWE-78", finding_class="vulnerability", verdict="confirmed", verified=1, **finding):
    base = {
        "title": f"finding {identifier}",
        "summary": f"summary {identifier}",
        "file_path": f"src/module_{identifier}.py",
        "line": 10,
    }
    base.update(finding)
    return {
        "id": identifier,
        "is_canonical": True,
        "canonical_id": identifier,
        "cwe": cwe,
        "finding_class": finding_class,
        "validation_verdict": verdict,
        "validation": {"verified_evidence_count": verified, "reachable": "yes", "summary": base["summary"]},
        "finding": base,
        "rank": None,
        "impact_level": None,
    }


def vector(text):
    values = dict(part.split(":") for part in text.split("/"))
    return [{"metric": key, "value": values[key], "justification": f"{key} from cited evidence"} for key in METRICS]


RCE = "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"  # 9.3 critical
RCE_LOW_PRIV = "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"  # 8.7 high
MINOR = "AV:N/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"  # 1.8 low


def answer(identifier, rank=1, *, basis="cvss", cvss=RCE, proposed="critical", **overrides):
    item = {
        "id": identifier,
        "rank": rank,
        "finding_class": "vulnerability",
        "rated_member_id": identifier,
        "rated_scenario": "single",
        "chain_finding_ids": [],
        "basis": basis,
        "cvss_metrics": vector(cvss) if basis == "cvss" else [],
        "cvss_not_applicable": {"category": "", "reason": ""},
        "rubric_level": "",
        "rubric_justification": "",
        "proposed_level": proposed,
        "level_change": {"category": "none", "reason": "", "evidence": []},
        "exploitability": {
            "attacker_position": "remote_unauthenticated",
            "privileges_required": "none",
            "user_interaction": "none",
            "preconditions": [],
            "maturity": "likely",
        },
        "confidence": {"level": "high", "basis": "verified evidence"},
        "business_risk": {"level": "high", "basis": "customer data"},
        "root_bug": "untrusted input reaches a command",
        "summary": "summary",
        "reasoning": "reasoning",
    }
    item.update(overrides)
    return item


def payload(*items):
    return {HELPER: True, "rankings": list(items)}


def verify_all(items, root):
    return [{**item, "verified": True, "verification": {"status": "verified"}} for item in items]


def check(items, targets, *, findings=None, anchors=(), final=True, context=True):
    return check_evidence_ranking_output(
        payload(*items),
        anchors=list(anchors),
        targets=targets,
        findings=findings if findings is not None else [*anchors, *targets],
        ranker=RANKER,
        deployment_context_present=context,
        evidence_root=EvidenceRoot(None),
        final_attempt=final,
        verify=verify_all,
    )


def by_id(updates):
    return {update["id"]: update for update in updates}


def evidence_item():
    return {
        "kind": "location",
        "path": "src/module_1.py",
        "line_start": 3,
        "line_end": 3,
        "snippet": "require_admin(request)",
        "pattern": "",
        "path_glob": "",
        "expectation": "match",
        "description": "compensating control",
    }


def test_schema_accepts_a_complete_answer():
    assert schema_errors(payload(answer(1)), evidence_ranking_schema()) == []


def test_unauthenticated_command_execution_is_computed_critical():
    updates = by_id(check([answer(1)], [record(1)]))
    severity = updates[1]["severity"]
    assert updates[1]["impact_level"] == "critical"
    technical = severity["technical_severity"]
    assert technical["method"] == "cvss4_base"
    assert technical["cvss"]["score"] == 9.3
    assert technical["cvss"]["vector"] == "CVSS:4.0/" + RCE
    assert set(technical["cvss"]["metrics"]) == set(METRICS)
    assert severity["severity_model"] == "cvss4-evidence/1"
    assert severity["ranker_content_sha256"]


def test_low_privilege_command_execution_scores_its_vector_not_a_guess():
    updates = by_id(check([answer(1, cvss=RCE_LOW_PRIV, proposed="high")], [record(1)]))
    assert updates[1]["severity"]["technical_severity"]["cvss"]["score"] == 8.7
    assert updates[1]["impact_level"] == "high"


def test_unjustified_reduction_is_retry_feedback_and_then_rejected():
    with pytest.raises(AssessmentOutputError, match="differs from the computed critical"):
        check([answer(1, proposed="high")], [record(1)], final=False)
    updates = by_id(check([answer(1, proposed="high")], [record(1)]))
    technical = updates[1]["severity"]["technical_severity"]
    assert updates[1]["impact_level"] == "critical"
    assert technical["level_change"]["accepted"] is False


def test_level_change_with_reason_and_verified_evidence_is_accepted():
    item = answer(
        1,
        proposed="high",
        level_change={
            "category": "compensating_control",
            "reason": "an administrator check guards the handler",
            "evidence": [evidence_item()],
        },
    )
    updates = by_id(check([item], [record(1)], final=False))
    technical = updates[1]["severity"]["technical_severity"]
    assert updates[1]["impact_level"] == "high"
    assert technical["computed_level"] == "critical"
    assert technical["level_change"]["accepted"] is True


def test_missing_control_without_evidenced_attack_is_capped():
    csrf = record(2, cwe="CWE-352", finding_class="missing_control", verdict="needs_runtime", verified=0)
    item = answer(
        2,
        basis="rubric",
        proposed="high",
        finding_class="missing_control",
        rubric_level="high",
        cvss_not_applicable={"category": "missing_control", "reason": "no exploit evidenced"},
    )
    with pytest.raises(AssessmentOutputError, match="cannot exceed medium"):
        check([item], [csrf], final=False)
    updates = by_id(check([item], [csrf]))
    assert updates[2]["impact_level"] == "medium"
    assert any("capped" in note for note in updates[2]["severity"]["guard_notes"])


def test_missing_control_cannot_use_cvss_without_an_evidenced_attack():
    secret = record(3, cwe="CWE-798", finding_class="insecure_configuration", verdict="needs_human", verified=0)
    item = answer(3, cvss=RCE, proposed="critical", finding_class="insecure_configuration")
    with pytest.raises(AssessmentOutputError, match="use basis rubric"):
        check([item], [secret], final=False)
    updates = by_id(check([item], [secret]))
    assert updates[3]["impact_level"] in ("medium", "low", "informational")
    assert updates[3]["severity"]["technical_severity"]["cvss"] is None


def test_evidenced_chain_is_rated_by_the_chain_impact():
    rce = record(1, title="Command execution in maintenance endpoint")
    csrf = record(2, cwe="CWE-352", finding_class="missing_control")
    chain = answer(
        2,
        rank=2,
        cvss="AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        proposed="high",
        finding_class="missing_control",
        rated_scenario="chain",
        chain_finding_ids=[1],
    )
    updates = by_id(check([answer(1), chain], [rce, csrf], final=False))
    technical = updates[2]["severity"]["technical_severity"]
    assert technical["rated_scenario"] == "chain"
    assert technical["chain_finding_ids"] == [1]
    assert technical["cvss"] is not None
    assert updates[2]["impact_level"] in ("high", "critical")


def test_chain_with_an_unevidenced_link_is_rejected():
    rce = record(1, verdict="needs_runtime", verified=0)
    csrf = record(2, cwe="CWE-352", finding_class="missing_control")
    chain = answer(
        2,
        rank=2,
        cvss=RCE,
        finding_class="missing_control",
        rated_scenario="chain",
        chain_finding_ids=[1],
    )
    with pytest.raises(AssessmentOutputError, match="chain is rated by its impact only when"):
        check([answer(1), chain], [rce, csrf], final=False)
    updates = by_id(check([answer(1), chain], [rce, csrf]))
    technical = updates[2]["severity"]["technical_severity"]
    assert technical["rated_scenario"] == "single"
    assert updates[2]["impact_level"] == "medium"
    assert "chain_not_evidenced" in updates[2]["severity"]["review"]


def test_rubric_needs_a_reason_and_confirmed_reachable_vulnerabilities_need_cvss():
    item = answer(1, basis="rubric", rubric_level="low", proposed="low")
    with pytest.raises(AssessmentOutputError) as error:
        check([item], [record(1)], final=False)
    text = " ".join(error.value.errors)
    assert "cvss_not_applicable.category" in text
    assert "rated with CVSS base metrics" in text


def test_business_risk_is_unknown_without_deployment_context():
    updates = by_id(check([answer(1)], [record(1)], context=False))
    assert updates[1]["severity"]["business_risk"] == {
        "level": "unknown",
        "basis": "no deployment context was supplied",
        "source": "none",
    }
    updates = by_id(check([answer(1)], [record(1)], context=True))
    assert updates[1]["severity"]["business_risk"]["level"] == "high"


def test_confidence_is_capped_by_the_validation_outcome():
    updates = by_id(check([answer(1, proposed="critical")], [record(1, verdict="inconclusive", verified=0)]))
    confidence = updates[1]["severity"]["confidence"]
    assert confidence == {
        **confidence,
        "level": "low",
        "model_level": "high",
        "cap_from_validation": "low",
    }


def test_four_dimensions_are_stored_separately():
    severity = by_id(check([answer(1)], [record(1)]))[1]["severity"]
    for key in ("technical_severity", "exploitability", "confidence", "business_risk"):
        assert isinstance(severity[key], dict)
    assert severity["exploitability"]["attacker_position"] == "remote_unauthenticated"


def test_cluster_is_rated_by_its_most_severe_member():
    canonical = record(1, cwe="CWE-200", title="Debug output discloses data", summary="leaks internal details")
    member = record(
        5,
        cwe="CWE-200",
        title="Remote code execution through the debug console",
        summary="The debug console executes arbitrary code",
    )
    member.update(is_canonical=False, canonical_id=1)
    item = answer(1, cvss="AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", proposed="medium")
    with pytest.raises(AssessmentOutputError, match="most severe member"):
        check([item], [canonical], findings=[canonical, member], final=False)
    updates = by_id(check([item], [canonical], findings=[canonical, member]))
    assert "cluster_rated_below_most_severe_member" in updates[1]["severity"]["review"]
    updates = by_id(check([answer(1, cvss=RCE, rated_member_id=5)], [canonical], findings=[canonical, member]))
    assert updates[1]["severity"]["review"] == []


def test_final_order_follows_levels_and_keeps_placement_within_a_level():
    anchor = record(7)
    anchor.update(rank=1, impact_level="medium")
    low = answer(1, rank=1, cvss=MINOR, proposed="low")
    critical = answer(2, rank=3, cvss=RCE, proposed="critical")
    updates = check([low, critical], [record(1), record(2)], anchors=[anchor])
    assert [update["id"] for update in updates] == [2, 7, 1]
    assert [update["rank"] for update in updates] == [1, 2, 3]
    assert by_id(updates)[1]["severity"]["requested_rank"] == 1


def test_coverage_errors_are_always_raised():
    with pytest.raises(AssessmentOutputError, match="missing target id"):
        check([answer(1)], [record(1), record(2)])


def test_prompt_lists_members_and_keeps_the_stage_marker():
    canonical = record(1)
    member = record(4, title="same sink, other workflow")
    member.update(is_canonical=False, canonical_id=1)
    prompt = build_evidence_ranking_prompt(
        target_context="Repository: example/app",
        ranker_text="rubric text",
        anchors=[],
        targets=[canonical],
        members_by_canonical={1: [member]},
        deployment_context="",
        attacker_model="anonymous internet users",
    )
    assert "Target findings JSON:" in prompt
    assert "anonymous internet users" in prompt
    assert "unknown" in prompt
    item = target_item(canonical, {1: [member]})
    assert [entry["id"] for entry in item["members"]] == [1, 4]


def test_scoring_selection_and_attacker_model_configuration():
    assert is_evidence_scoring(RANKER)
    assert not is_evidence_scoring({"scoring": "definitions"})
    assert not is_evidence_scoring(None)
    config = assessment_configuration({"configuration": {"attacker_model": "  internal staff  "}})
    assert config["attacker_model"] == "internal staff"
