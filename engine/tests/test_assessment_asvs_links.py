from open_kritt_engine.assessments.asvs_links import (
    BROAD_CWE_LINKS,
    EXCLUDED_LINKS,
    SUPPLEMENTAL_LINKS,
    cwe_requirement_links,
    is_documentation_requirement,
    link_review_table,
    reviewed_links,
)
from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.requirements import (
    consolidate_requirements,
    finding_advisory_requirement_ids,
    finding_requirement_mapping,
)

CATALOG = load_catalog()


def test_every_policy_entry_names_a_real_requirement_and_an_official_link():
    for (cwe, requirement_id), reason in EXCLUDED_LINKS.items():
        assert CATALOG.requirement(requirement_id) is not None, requirement_id
        assert requirement_id in CATALOG.cwe_to_requirements(cwe), (cwe, requirement_id)
        assert reason
    for cwe, links in SUPPLEMENTAL_LINKS.items():
        for requirement_id, reason in links:
            assert CATALOG.requirement(requirement_id) is not None, requirement_id
            assert requirement_id not in CATALOG.cwe_to_requirements(cwe), (cwe, requirement_id)
            assert reason


def test_wrong_official_links_are_excluded_and_replaced_by_the_direct_requirement():
    assert cwe_requirement_links(CATALOG, "CWE-79", 3) == (["V1.2.1"], [])
    uses = {decision.requirement_id: decision.use for decision in reviewed_links(CATALOG, "CWE-79")}
    assert uses == {"V3.2.3": "excluded", "V1.2.1": "deterministic"}
    assert cwe_requirement_links(CATALOG, "CWE-200", 3) == ([], [])
    deterministic, _ = cwe_requirement_links(CATALOG, "CWE-798", 3)
    assert "V6.3.2" not in deterministic and "V7.2.2" not in deterministic


def test_broad_cwes_and_documentation_requirements_are_advisory_only():
    deterministic, advisory = cwe_requirement_links(CATALOG, "CWE-287", 3)
    assert deterministic == [] and len(advisory) > BROAD_CWE_LINKS
    deterministic, advisory = cwe_requirement_links(CATALOG, "CWE-20", 3)
    assert "V2.1.1" in advisory and "V2.1.1" not in deterministic
    assert is_documentation_requirement(CATALOG.requirement("V2.1.1").text)
    assert not is_documentation_requirement(CATALOG.requirement("V1.2.1").text)
    assert not is_documentation_requirement(CATALOG.requirement("V16.2.3").text)


def test_specific_links_stay_deterministic_and_levels_are_respected():
    assert cwe_requirement_links(CATALOG, "CWE-89", 3)[0] == ["V1.2.4"]
    assert cwe_requirement_links(CATALOG, "CWE-209", 1)[0] == []
    assert cwe_requirement_links(CATALOG, "CWE-209", 2)[0] == ["V16.5.1"]
    table = link_review_table(CATALOG, ["CWE-79"])
    assert {"cwe", "requirement_id", "use", "reason", "official"} <= set(table[0])


def finding(identifier, cwe, verdict="confirmed", asvs=()):
    return {
        "id": identifier,
        "is_canonical": True,
        "source_kind": "scan_finding",
        "cwe": cwe,
        "asvs_requirements": list(asvs),
        "validation_verdict": verdict,
        "validation": {
            "verified_evidence_count": 1,
            "evidence": [{"kind": "location", "path": "src/a.py", "verified": True}],
        },
        "finding": {"summary": "s", "file_path": "src/a.py", "line": 3},
    }


def test_mapping_uses_reviewed_links_and_explicit_ids_win():
    assert finding_requirement_mapping(finding(1, "CWE-79"), CATALOG, 3) == (["V1.2.1"], "cwe")
    assert finding_advisory_requirement_ids(finding(1, "CWE-287"), CATALOG, 3)
    named = finding(2, "CWE-287", asvs=("V6.2.1",))
    assert finding_requirement_mapping(named, CATALOG, 3) == (["V6.2.1"], "explicit")
    assert finding_advisory_requirement_ids(named, CATALOG, 3) == []


def test_a_confirmed_broad_cwe_finding_sends_its_requirements_to_review_without_failing_them():
    rows = consolidate_requirements(
        CATALOG,
        level=3,
        section_decisions={},
        model_results={},
        findings=[finding(1, "CWE-287")],
        not_assessed_reasons={},
        evidence_available=True,
    )
    advisory = set(cwe_requirement_links(CATALOG, "CWE-287", 3)[1])
    touched = [row for row in rows if row["requirement_id"] in advisory]
    assert touched and all((row["status"], row["reason"]) == ("not_tested", "requires_review") for row in touched)
    assert not any(row["status"] == "fail" for row in rows)
