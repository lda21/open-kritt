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


def csrf(identifier, path, line, *, title="Missing anti-forgery token", summary="A forged request changes state."):
    return record(
        identifier,
        path=path,
        line=line,
        cwe="CWE-352",
        finding_class="missing_control",
        title=title,
        summary=summary,
        vulnerability_type="Cross-site request forgery",
    )


def test_control_gap_instances_at_different_endpoints_are_split_and_grouped():
    records = [
        csrf(1, "src/views/profile.py", 40),
        csrf(2, "src/views/settings.py", 12),
        csrf(3, "src/views/admin.py", 88),
    ]
    clusters = build_global_clusters(
        records,
        exact=[[1], [2], [3]],
        confirmed=[{"ids": [1, 2, 3], "reason": "the same missing anti-forgery middleware"}],
        cluster_prefix="a1",
    )
    assert {clusters[item]["canonical_id"] for item in (1, 2, 3)} == {1, 2, 3}
    assert all(clusters[item]["dedupe_method"] == "singleton" for item in (1, 2, 3))
    details = clusters[1]["dedupe_details"]
    assert details["control_gap_group"]["finding_ids"] == [1, 2, 3]
    assert details["control_gap_group"]["id"] == clusters[3]["dedupe_details"]["control_gap_group"]["id"]
    assert details["review"] is True
    assert details["post_check"][0]["action"] == "split"
    assert details["post_check"][0]["reasons"] == ["control_gap_instance"]


def test_model_control_gap_groups_name_the_control_and_keep_instances_separate():
    records = [csrf(1, "src/views/profile.py", 40), csrf(2, "src/views/settings.py", 12)]
    clusters = build_global_clusters(
        records,
        exact=[[1], [2]],
        confirmed=[{"ids": [1], "reason": "alone"}, {"ids": [2], "reason": "alone"}],
        cluster_prefix="a1",
        control_gap_groups=[{"ids": [1, 2], "control": "anti-forgery tokens", "reason": "no middleware"}],
    )
    assert clusters[1]["canonical_id"] == 1 and clusters[2]["canonical_id"] == 2
    assert clusters[2]["dedupe_details"]["control_gap_group"]["control"] == "anti-forgery tokens"
    assert clusters[2]["dedupe_details"]["review"] is False


def test_forged_request_to_a_command_endpoint_is_not_merged_with_a_login_form_instance():
    records = [
        csrf(1, "src/views/login.py", 20, summary="A forged login request signs the victim in."),
        csrf(
            2,
            "src/views/tools.py",
            55,
            summary="A forged request to this endpoint executes arbitrary OS commands on the server.",
        ),
    ]
    clusters = build_global_clusters(
        records,
        exact=[[1], [2]],
        confirmed=[{"ids": [1, 2], "reason": "same missing token"}],
        cluster_prefix="a2",
        related=[{"ids": [2, 1], "relation": "chain", "reason": "forgery reaches command execution"}],
    )
    assert clusters[1]["canonical_id"] == 1 and clusters[2]["canonical_id"] == 2
    assert clusters[2]["dedupe_details"]["impact_classes"][0] == "code_execution"
    assert {"finding_id": 1, "relation": "chain", "reason": "forgery reaches command execution"} in clusters[2][
        "dedupe_details"
    ]["related"]


def test_first_party_code_injection_and_a_component_advisory_are_linked_not_merged():
    advisory = component(2, name="example-template", advisory="GHSA-2c3x-4f5g-6h7j")
    flaw = record(
        1,
        path="src/render.py",
        line=31,
        cwe="CWE-94",
        title="Code injection through the template API",
        summary="User input reaches example-template compile (GHSA-2c3x-4f5g-6h7j); code injection.",
        vulnerability_type="Code injection",
    )
    clusters = build_global_clusters(
        [flaw, advisory],
        exact=[[1], [2]],
        confirmed=[{"ids": [1, 2], "reason": "same advisory"}],
        cluster_prefix="a3",
    )
    assert clusters[1]["canonical_id"] == 1 and clusters[2]["canonical_id"] == 2
    related = clusters[1]["dedupe_details"]["related"]
    assert related == [
        {"finding_id": 2, "relation": "vulnerability_and_advisory", "reason": "vulnerability_and_advisory"}
    ]


def test_reflected_and_stored_cross_site_scripting_at_different_sinks_stay_separate():
    reflected = record(
        1, path="src/views/search.py", line=14, cwe="CWE-79", vulnerability_type="Reflected cross-site scripting"
    )
    stored = record(
        2, path="src/views/comments.py", line=90, cwe="CWE-79", vulnerability_type="Stored cross-site scripting"
    )
    clusters = build_global_clusters(
        [reflected, stored],
        exact=[[1], [2]],
        confirmed=[{"ids": [1, 2], "reason": "both are XSS"}],
        cluster_prefix="a4",
    )
    assert clusters[1]["canonical_id"] == 1 and clusters[2]["canonical_id"] == 2
    assert clusters[1]["dedupe_details"]["post_check"][0]["reasons"] == ["different_location"]
    assert clusters[1]["dedupe_details"]["distinct_locations"] == ["src/views/search.py:14"]


def test_information_exposure_and_authorization_at_different_locations_are_split():
    exposure = record(
        1,
        path="src/api/users.py",
        line=30,
        cwe="CWE-200",
        title="Verbose error discloses internal paths",
        vulnerability_type="Information exposure",
    )
    access = record(
        2,
        path="src/api/orders.py",
        line=70,
        cwe="CWE-862",
        title="Missing authorization on order lookup",
        vulnerability_type="Missing authorization",
    )
    clusters = build_global_clusters(
        [exposure, access],
        exact=[[1], [2]],
        confirmed=[{"ids": [1, 2], "reason": "same API module"}],
        cluster_prefix="a5",
    )
    assert clusters[1]["canonical_id"] == 1 and clusters[2]["canonical_id"] == 2
    assert clusters[1]["dedupe_details"]["post_check"][0]["reasons"] == ["different_location_and_impact"]
    assert clusters[2]["dedupe_details"]["related"][0]["relation"] == "split_for_review"


def test_same_location_and_cwe_from_several_analyses_is_pre_merged():
    first = {**record(1, line=40), "source_workflow_name": "analysis-a"}
    second = {**record(2, line=41, confidence="high"), "source_workflow_name": "analysis-b"}
    far = {**record(3, line=60), "source_workflow_name": "analysis-c"}
    clusters = build_global_clusters([first, second, far], exact=[[1], [2], [3]], confirmed=[], cluster_prefix="a6")
    assert clusters[1]["canonical_id"] == 2 and clusters[1]["dedupe_method"] == "pre_merge"
    assert clusters[3]["dedupe_method"] == "singleton"
    details = clusters[2]["dedupe_details"]
    assert details["sources"] == ["analysis-a", "analysis-b"]
    assert [entry["finding_id"] for entry in details["affected_locations"]] == [1, 2]
    assert clusters[1]["dedupe_details"] == {"version": 2, "canonical_id": 2, "cluster_id": "a6:2"}
    assert (
        build_global_clusters([first, second], exact=[[1], [2]], confirmed=[], cluster_prefix="x", pre_merge=False)[1][
            "dedupe_method"
        ]
        == "singleton"
    )


def test_pre_merge_skips_unknown_cwes_and_component_findings():
    unknown = [record(1, line=40, cwe="CWE-unknown"), record(2, line=41, cwe="CWE-unknown")]
    clusters = build_global_clusters(unknown, exact=[[1], [2]], confirmed=[], cluster_prefix="p")
    assert clusters[1]["canonical_id"] != clusters[2]["canonical_id"]


def test_merged_duplicates_keep_every_location_and_the_union_of_impacts():
    first = {**record(1, line=10, cwe="CWE-89"), "source_workflow_name": "analysis-a"}
    second = {
        **record(
            2, path="src/routes.py", line=5, cwe="CWE-89", evidence_locations=["src/routes.py:5", "src/app.py:10"]
        ),
        "source_workflow_name": "analysis-b",
    }
    clusters = build_global_clusters(
        [first, second],
        exact=[[1], [2]],
        confirmed=[{"ids": [1, 2], "reason": "route and handler of one query"}],
        cluster_prefix="a8",
    )
    canonical = clusters[1]["canonical_id"]
    details = clusters[canonical]["dedupe_details"]
    assert clusters[1]["dedupe_method"] == "llm"
    assert details["distinct_locations"] == ["src/app.py:10", "src/routes.py:5"]
    assert details["impact_classes"] == ["data_access"]
    assert details["cwes"] == ["CWE-89"]
    assert details["review"] is False


def test_validate_dedupe_output_returns_groups_and_links_and_checks_their_ids():
    answer = helper(
        [{"ids": [1], "reason": "a"}, {"ids": [2], "reason": "b"}, {"ids": [3], "reason": "c"}],
        control_gap_groups=[{"ids": [2, 1], "control": "anti-forgery tokens", "reason": "shared"}],
        related=[{"ids": [3, 1], "relation": "chain", "reason": "enables"}],
    )
    result = validate_dedupe_output(answer, ids=[1, 2, 3])
    assert result["control_gap_groups"] == [{"ids": [1, 2], "control": "anti-forgery tokens", "reason": "shared"}]
    assert result["related"] == [{"ids": [3, 1], "relation": "chain", "reason": "enables"}]
    bad = helper(
        [{"ids": [1, 2, 3], "reason": "a"}],
        related=[{"ids": [1, 9], "relation": "chain", "reason": "unknown"}],
    )
    with pytest.raises(AssessmentOutputError) as raised:
        validate_dedupe_output(bad, ids=[1, 2, 3])
    assert "related[0] contains unknown ids [9]" in raised.value.errors


def test_old_dedupe_outputs_with_only_clusters_still_finalize():
    records = [record(1, line=10), record(2, line=200, cwe="CWE-22")]
    clusters = build_global_clusters(
        records, exact=[[1], [2]], confirmed=[{"ids": [1], "reason": "alone"}], cluster_prefix="old"
    )
    assert clusters[1]["dedupe_details"]["control_gap_group"] is None
    assert clusters[1]["dedupe_details"]["related"] == []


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


def helper(clusters, *, control_gap_groups=(), related=()):
    return {
        "_kritt_extractor_helper": True,
        "clusters": clusters,
        "control_gap_groups": list(control_gap_groups),
        "related": list(related),
    }


def test_validate_dedupe_output_accepts_a_full_partition():
    clusters = validate_dedupe_output(
        helper([{"ids": [3, 1], "reason": "same root cause"}, {"ids": [2], "reason": "different flaw"}]), ids=[1, 2, 3]
    )["clusters"]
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
    clusters = validate_dedupe_output(answer, ids=[1, 2, 3], components=components, final_attempt=True)["clusters"]
    assert all(len(cluster["ids"]) == 1 for cluster in clusters)
    allowed = validate_dedupe_output(
        helper([{"ids": [1, 3], "reason": "same"}, {"ids": [2], "reason": "alone"}]),
        ids=[1, 2, 3],
        components=components,
    )["clusters"]
    assert allowed[0]["ids"] == [1, 3]


def test_validate_dedupe_output_rejects_schema_violations():
    with pytest.raises(AssessmentOutputError):
        validate_dedupe_output({"clusters": []}, ids=[1])
    with pytest.raises(AssessmentOutputError):
        validate_dedupe_output(helper([{"ids": [], "reason": "x"}]), ids=[1])
