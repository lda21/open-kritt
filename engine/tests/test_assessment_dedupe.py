import pytest

from open_kritt_engine.assessments.dedupe import (
    BLOCK_LINE_WINDOW,
    UnionFind,
    advisory_ids,
    build_dedupe_prompt,
    build_global_clusters,
    candidate_blocks,
    candidate_edges,
    choose_canonical,
    dedupe_item,
    exact_groups,
    exact_representatives,
    finding_fingerprint,
    known_component_names,
    record_components,
    validate_dedupe_output,
)
from open_kritt_engine.assessments.schemas import AssessmentOutputError


def record(identifier, *, path="src/app.py", line=10, cwe="CWE-89", finding_class="vulnerability", **finding):
    body = {
        "title": f"finding {identifier}",
        "summary": "summary",
        "file_path": path,
        "line": line,
        "cwe": cwe,
        "finding_class": finding_class,
        "confidence": "medium",
        "evidence_locations": [f"{path}:{line}"],
        "vulnerability_type": "SQL injection",
        "trigger_flow": ["a", "b"],
    }
    body.update(finding)
    return {
        "id": identifier,
        "source_kind": "scan_finding",
        "cwe": cwe,
        "finding_class": finding_class,
        "finding": body,
    }


def component(identifier, *, name="example-parser", version="1.2.0", advisory="GHSA-2c3x-4f5g-6h7j", aliases=()):
    value = record(identifier, path="package.json", line=0, cwe="CWE-1321", finding_class="vulnerable_component")
    value["source_kind"] = "tool_finding"
    value["finding"]["original"] = {
        "tool": "example-sca",
        "component": name,
        "version": version,
        "advisory_id": advisory,
        "rule_id": advisory,
        "aliases": list(aliases),
    }
    return value


# ---------------------------------------------------------------------------
# Fingerprints and exact groups
# ---------------------------------------------------------------------------


def test_fingerprint_buckets_lines_and_normalizes_paths():
    base = finding_fingerprint(record(1, line=12))
    assert finding_fingerprint(record(2, line=18, path="/workspace/src/app.py")) == base
    assert finding_fingerprint(record(3, line=21)) != base
    assert finding_fingerprint(record(4, line=12, cwe="CWE-79")) != base
    assert finding_fingerprint(record(5, line=12, finding_class="missing_control")) != base
    assert len(base) == 40


def test_unknown_cwe_fingerprint_includes_the_weakness_type():
    first = record(1, cwe="CWE-unknown", vulnerability_type="Open redirect")
    second = record(2, cwe="CWE-unknown", vulnerability_type="Missing authorization")
    third = record(3, cwe="CWE-unknown", vulnerability_type="open   REDIRECT")
    assert finding_fingerprint(first) != finding_fingerprint(second)
    assert finding_fingerprint(first) == finding_fingerprint(third)


def test_tool_fingerprints_include_rule_component_and_version():
    assert finding_fingerprint(component(1)) == finding_fingerprint(component(2))
    assert finding_fingerprint(component(1)) != finding_fingerprint(component(3, version="1.2.1"))
    assert finding_fingerprint(component(1)) != finding_fingerprint(component(4, advisory="GHSA-9wpq-8vmr-cfgh"))
    assert finding_fingerprint(component(1)) != finding_fingerprint(component(5, name="other"))


def test_exact_groups_and_representatives_prefer_confidence_then_evidence_then_id():
    records = [
        record(3, line=11),
        record(1, line=12),
        record(2, line=13, confidence="high"),
        record(4, line=40),
    ]
    assert exact_groups(records) == [[1, 2, 3], [4]]
    representatives, groups = exact_representatives(records)
    assert [item["id"] for item in representatives] == [2, 4]
    assert groups == [[1, 2, 3], [4]]
    more_evidence = record(9, evidence_locations=["a:1", "b:2"])
    assert choose_canonical([record(1), more_evidence])["id"] == 9
    assert choose_canonical([record(7), record(5)])["id"] == 5


def test_stored_fingerprint_is_used_when_present():
    first = {**record(1), "fingerprint": "same"}
    second = {**record(2, path="other.py"), "fingerprint": "same"}
    assert exact_groups([first, second]) == [[1, 2]]


# ---------------------------------------------------------------------------
# Union-find
# ---------------------------------------------------------------------------


def test_union_find_merges_transitively_and_keeps_the_lowest_root():
    union_find = UnionFind([5, 4, 3, 2, 1])
    union_find.union(5, 4)
    union_find.union(2, 3)
    union_find.union(4, 3)
    assert union_find.find(5) == 2
    assert union_find.groups() == [[1], [2, 3, 4, 5]]
    assert union_find.union(2, 5) == 2
    union_find.add(9)
    assert union_find.groups()[-1] == [9]


# ---------------------------------------------------------------------------
# Candidate blocking
# ---------------------------------------------------------------------------


def test_nearby_lines_in_one_file_are_candidates():
    records = [
        record(1, line=10, cwe="CWE-89"),
        record(2, line=10 + BLOCK_LINE_WINDOW, cwe="CWE-200"),
        record(3, line=10 + 2 * BLOCK_LINE_WINDOW, cwe="CWE-352"),
    ]
    assert candidate_edges(records) == {(1, 2), (2, 3)}


def test_same_cwe_family_in_one_file_is_a_candidate_even_when_far_apart():
    records = [
        record(1, line=10, cwe="CWE-89"),
        record(2, line=500, cwe="CWE-78"),
        record(3, line=900, cwe="CWE-352"),
        record(4, line=500, cwe="CWE-89", path="other.py"),
    ]
    assert candidate_edges(records) == {(1, 2)}


def test_unknown_cwe_is_not_a_family():
    records = [record(1, line=10, cwe="CWE-unknown"), record(2, line=900, cwe="CWE-unknown")]
    assert candidate_edges(records) == set()


def test_same_component_with_shared_advisory_or_alias_is_a_candidate():
    records = [
        component(1, version="1.2.0"),
        component(2, version="1.3.0", advisory="CVE-2099-0001", aliases=["GHSA-2c3x-4f5g-6h7j"]),
        component(3, name="other-lib", advisory="GHSA-2c3x-4f5g-6h7j"),
    ]
    for item in records:
        item["finding"]["file_path"] = ""
    assert candidate_edges(records) == {(1, 2)}


def test_cited_advisory_links_an_analysis_finding_to_the_tool_finding():
    analysis = record(
        1,
        path="src/calc.py",
        line=40,
        cwe="CWE-94",
        finding_class="vulnerable_component",
        summary="The parser is affected by ghsa-2c3x-4f5g-6h7j and evaluates expressions.",
    )
    tool = component(2)
    assert advisory_ids(analysis) == {"ghsa-2c3x-4f5g-6h7j"}
    assert candidate_edges([analysis, tool]) == {(1, 2)}


def test_advisory_pattern_ignores_partial_identifiers():
    value = record(1, summary="See XGHSA-2c3x-4f5g-6h7j-extra and CVE-21-1 but not CVE-2024-12345678901.")
    assert advisory_ids(value) == set()
    assert advisory_ids(record(2, title="CVE-2024-1234 in parser")) == {"cve-2024-1234"}


def test_different_known_components_are_never_candidates():
    left = component(1, name="first-lib", advisory="GHSA-aaaa-bbbb-cccc")
    right = component(2, name="second-lib", advisory="GHSA-dddd-eeee-ffff")
    assert candidate_edges([left, right]) == set()
    same = component(3, name="first-lib", advisory="GHSA-gggg-hhhh-jjjj")
    assert candidate_edges([left, right, same]) == {(1, 3)}


def test_component_findings_are_matched_to_tool_components_by_name():
    names = known_component_names([component(1, name="sql-driver2"), component(2, name="parser")])
    outdated = record(3, path="package.json", line=12, cwe="CWE-1104", finding_class="vulnerable_component")
    outdated["finding"]["title"] = "Outdated sql-driver2 release"
    assert record_components(outdated, names) == frozenset({"sql-driver2"})
    other = record(4, finding_class="vulnerable_component", title="Outdated sql-driver release")
    assert record_components(other, names) == frozenset()
    code = record(5, title="Injection through the parser")
    assert record_components(code, names) == frozenset()


def test_component_finding_links_to_its_tool_findings_and_not_to_other_components():
    first = component(1, name="first-lib", advisory="GHSA-aaaa-bbbb-cccc")
    second = component(2, name="second-lib", advisory="GHSA-dddd-eeee-ffff")
    outdated = record(3, path="package.json", line=0, cwe="CWE-1104", finding_class="vulnerable_component")
    outdated["finding"]["title"] = "first-lib is several major versions behind"
    assert candidate_edges([first, second, outdated]) == {(1, 3)}


def test_same_cwe_with_a_shared_cited_file_is_a_candidate_across_files():
    route = record(1, path="routes/app.py", line=5, cwe="CWE-639", evidence_locations=["handlers/profile.py:80"])
    handler = record(2, path="handlers/profile.py", line=80, cwe="CWE-639")
    unrelated = record(3, path="handlers/other.py", line=80, cwe="CWE-639")
    assert candidate_edges([route, handler, unrelated]) == {(1, 2)}


def test_missing_controls_with_the_same_cwe_are_candidates_anywhere():
    first = record(1, path="src/login.py", line=5, cwe="CWE-307", finding_class="missing_control")
    second = record(2, path="config/server.py", line=300, cwe="CWE-307", finding_class="missing_control")
    flaw = record(3, path="src/other.py", line=5, cwe="CWE-307")
    assert candidate_edges([first, second, flaw]) == {(1, 2)}


def test_candidate_blocks_keep_the_same_cwe_together():
    records = [
        record(1, line=1, cwe="CWE-89"),
        record(2, line=2, cwe="CWE-79"),
        record(3, line=3, cwe="CWE-89"),
        record(4, line=4, cwe="CWE-79"),
    ]
    assert candidate_blocks(records, max_block_size=2) == [[1, 3], [2, 4]]


def test_candidate_blocks_split_large_components():
    records = [record(identifier, line=identifier) for identifier in range(1, 8)]
    blocks = candidate_blocks(records, max_block_size=3)
    assert blocks == [[1, 2, 3], [4, 5, 6]]
    assert candidate_blocks([record(1, line=1), record(2, line=500, cwe="CWE-352")]) == []


# ---------------------------------------------------------------------------
# Global clusters
# ---------------------------------------------------------------------------


def test_global_clusters_union_exact_groups_and_confirmed_clusters():
    records = [
        record(1, line=10),
        record(2, line=12, confidence="high"),
        record(3, line=30, cwe="CWE-79"),
        record(4, line=200, cwe="CWE-22"),
        record(5, line=300, cwe="CWE-22"),
    ]
    clusters = build_global_clusters(
        records,
        exact=[[1, 2], [3], [4], [5]],
        confirmed=[{"ids": [2, 3], "reason": "same handler builds both"}, {"ids": [4], "reason": "alone"}],
        cluster_prefix="a7",
    )
    assert clusters[1]["canonical_id"] == 2
    assert clusters[3]["cluster_id"] == "a7:2"
    assert clusters[1]["member_ids"] == [1, 2, 3]
    assert [clusters[item]["is_canonical"] for item in (1, 2, 3)] == [False, True, False]
    assert clusters[1]["dedupe_method"] == "llm"
    assert clusters[1]["dedupe_reason"] == "same handler builds both"
    assert clusters[4]["dedupe_method"] == "singleton"
    assert clusters[4]["is_canonical"] is True
    assert clusters[5]["member_ids"] == [5]


def test_exact_only_clusters_say_so_and_unknown_ids_are_ignored():
    records = [record(1, line=10), record(2, line=12)]
    clusters = build_global_clusters(
        records, exact=[[1, 2, 99]], confirmed=[{"ids": [1, 77], "reason": "x"}], cluster_prefix="p"
    )
    assert clusters[2]["dedupe_method"] == "exact"
    assert clusters[2]["canonical_id"] == 1
    assert "identical fingerprint" in clusters[2]["dedupe_reason"]
    assert set(clusters) == {1, 2}


# ---------------------------------------------------------------------------
# Model job
# ---------------------------------------------------------------------------


def test_dedupe_prompt_lists_items_without_empty_fields():
    prompt = build_dedupe_prompt(target_context="repo at abc", records=[record(2), component(1)])
    assert "Findings JSON:" in prompt
    assert prompt.index('"id":1') < prompt.index('"id":2')
    item = dedupe_item(component(1))
    assert item["component"] == "example-parser"
    assert item["advisory_id"] == "GHSA-2c3x-4f5g-6h7j"
    assert item["source"] == "example-sca"
    assert item["advisory_ids"] == ["ghsa-2c3x-4f5g-6h7j"]
    assert "explanation" not in item
    assert "Findings about different components (packages, libraries, images) are never duplicates" in prompt
    assert "cite the same advisory for the same component are duplicates" in prompt
    assert dedupe_item(record(3))["trigger_flow"] == '["a", "b"]'


def helper(clusters):
    return {"_kritt_extractor_helper": True, "clusters": clusters}


def test_validate_dedupe_output_accepts_a_full_partition():
    clusters = validate_dedupe_output(
        helper([{"ids": [3, 1], "reason": "same root cause"}, {"ids": [2], "reason": "different flaw"}]), ids=[1, 2, 3]
    )
    assert clusters == [{"ids": [1, 3], "reason": "same root cause"}, {"ids": [2], "reason": "different flaw"}]


@pytest.mark.parametrize(
    ("clusters", "message"),
    [
        ([{"ids": [1, 2], "reason": "x"}], "ids missing from the clusters: [3]"),
        ([{"ids": [1, 2, 3, 4], "reason": "x"}], "clusters[0] contains unknown id 4"),
        ([{"ids": [1, 2], "reason": "x"}, {"ids": [2, 3], "reason": "y"}], "id 2 appears in more than one cluster"),
    ],
)
def test_validate_dedupe_output_reports_partition_errors(clusters, message):
    with pytest.raises(AssessmentOutputError) as raised:
        validate_dedupe_output(helper(clusters), ids=[1, 2, 3])
    assert message in raised.value.errors


def test_mixed_component_cluster_is_feedback_then_left_unmerged():
    components = {1: frozenset({"first-lib"}), 2: frozenset({"second-lib"}), 3: frozenset()}
    answer = helper([{"ids": [1, 2, 3], "reason": "same manifest"}])
    with pytest.raises(AssessmentOutputError) as raised:
        validate_dedupe_output(answer, ids=[1, 2, 3], components=components)
    assert "mixes findings about different components (first-lib, second-lib)" in raised.value.errors[0]
    clusters = validate_dedupe_output(answer, ids=[1, 2, 3], components=components, final_attempt=True)
    assert all(len(cluster["ids"]) == 1 for cluster in clusters)
    allowed = validate_dedupe_output(
        helper([{"ids": [1, 3], "reason": "same"}, {"ids": [2], "reason": "alone"}]),
        ids=[1, 2, 3],
        components=components,
    )
    assert allowed[0]["ids"] == [1, 3]


def test_validate_dedupe_output_rejects_schema_violations():
    with pytest.raises(AssessmentOutputError):
        validate_dedupe_output({"clusters": []}, ids=[1])
    with pytest.raises(AssessmentOutputError):
        validate_dedupe_output(helper([{"ids": [], "reason": "x"}]), ids=[1])
