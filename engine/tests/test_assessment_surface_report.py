import pytest

from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.evidence import EvidenceRoot
from open_kritt_engine.assessments.report import (
    apply_revision_to_assurance,
    assurance_statement,
    build_report,
    canonical_findings_section,
    job_statistics,
    md_cell,
    member_source_revision,
    not_tested_counts,
    render_markdown,
    report_revision,
    status_counts,
)
from open_kritt_engine.assessments.surface import (
    build_surface,
    classify_path,
    covered_files,
    inventory_statistics,
    iter_strings,
    mentioned_paths,
    workspace_digest,
)

CATALOG = load_catalog()


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "category"),
    [
        ("src/app.py", "source"),
        ("./src/app.py", "source"),
        ("lib/Handler.java", "source"),
        ("web/index.tsx", "source"),
        ("package.json", "manifest"),
        ("services/api/go.mod", "manifest"),
        ("requirements-dev.txt", "manifest"),
        ("app/App.csproj", "manifest"),
        (".github/workflows/ci.yml", "ci"),
        ("./.github/workflows/ci.yml", "ci"),
        (".gitlab-ci.yml", "ci"),
        ("tests/test_app.py", "test"),
        ("src/app.test.js", "test"),
        ("Dockerfile", "infrastructure"),
        ("deploy/main.tf", "infrastructure"),
        ("docker-compose.prod.yml", "infrastructure"),
        ("k8s/deployment.yaml", "infrastructure"),
        (".env.example", "configuration"),
        ("config/settings.yaml", "configuration"),
        ("nginx.conf", "configuration"),
        ("README.md", "documentation"),
        ("docs/guide.txt", "documentation"),
        ("LICENSE", "documentation"),
        ("docs/conf.py", "source"),
        ("static/logo.png", "asset"),
        ("data/blob.xyz", "asset"),
        # .NET / MSBuild build configuration is manifest, not asset or configuration
        ("Directory.Packages.props", "manifest"),
        ("src/Directory.Build.props", "manifest"),
        ("Directory.Build.targets", "manifest"),
        ("src/Api/packages.lock.json", "manifest"),
        ("global.json", "manifest"),
        ("NuGet.Config", "manifest"),
        ("src/Web/libman.json", "manifest"),
        ("build/Common.props", "manifest"),
        ("build/Signing.targets", "manifest"),
        ("infra/main.bicepparam", "infrastructure"),
        ("main.bicep", "infrastructure"),
        # test projects by directory name
        ("Tests/HomeTests.cs", "test"),
        ("src/UnitTests/Helpers.cs", "test"),
        ("src/IntegrationTest/Setup.cs", "test"),
        ("src/MyApp.Tests/Fixture.cs", "test"),
        ("src/MyApp.UnitTests/Fixture.cs", "test"),
        ("src/latest/handler.py", "source"),
        ("src/contests/handler.py", "source"),
        ("src/MyApp.Testing/handler.cs", "source"),
    ],
)
def test_classify_path(path, category):
    assert classify_path(path) == category


# ---------------------------------------------------------------------------
# Coverage
# ---------------------------------------------------------------------------


def test_iter_strings_yields_keys_and_values():
    assert list(iter_strings({"a/b.py": ["x", {"k": 1}], "n": None})) == ["a/b.py", "x", "k", "n"]


def test_mentioned_paths_strips_runner_prefixes_and_line_suffixes():
    mentions = mentioned_paths(
        ["see /workspace/src/app.py:12 and config/settings.yaml, then README", "no path here", "lib\\win.cs"]
    )
    assert {"src/app.py", "config/settings.yaml", "lib/win.cs"} <= mentions
    assert "README" not in mentions


def test_covered_files_match_full_paths_suffixes_and_unique_basenames():
    files = ["src/app.py", "src/util/helpers.py", "a/config.yaml", "b/config.yaml", "pkg/Makefile", "web/main.js"]
    mentions = {"src/app.py", "util/helpers.py", "config.yaml", "Makefile", "main.js"}
    assert covered_files(files, mentions) == {"src/app.py", "src/util/helpers.py", "web/main.js", "pkg/Makefile"}
    assert "a/config.yaml" not in covered_files(files, mentions)


def test_files_cited_by_findings_without_an_extension_or_with_a_leading_dot_are_covered():
    mentions = mentioned_paths(
        [
            "The image runs as root (Dockerfile:12).",
            "Secrets are not excluded by .dockerignore.",
            "See deploy/.env.example, then the Makefile.",
            "profile data",
        ]
    )
    assert {"Dockerfile", ".dockerignore", "deploy/.env.example", "Makefile"} <= mentions
    assert "dockerignore" not in mentions
    files = ["Dockerfile", ".dockerignore", "deploy/.env.example", "Makefile", "docs/profile"]
    assert covered_files(files, mentions) == {"Dockerfile", ".dockerignore", "deploy/.env.example", "Makefile"}


def test_inventory_statistics_count_units_by_depth_one_origin():
    answers = [
        {"inventory_unit_id": "u1", "inventory_unit_kind": "entrypoint", "inventory_unit_locations": ["a.py:1"]},
        {"results": [{"inventory_unit_id": "u2"}, {"inventory_unit_id": "u3"}]},
        {"unit_id": "u1", "unit_origin": "inventory", "completeness_evidence": "listed"},
        {"unit_id": "u2", "unit_origin": "INVENTORY"},
        {"unit_id": "u9", "unit_origin": "completeness_check", "unit_locations": ["b.py:4"]},
        {"items": [{"unit_id": "u10", "unit_origin": "completeness_check"}]},
        {"unit_id": "u11"},
        {"unit_id": "u12", "unit_origin": "guess"},
        "not a dict",
        None,
    ]
    assert inventory_statistics(4, answers) == {
        "scan_id": 4,
        "inventory_units": 3,
        "completeness_units": 6,
        "units_by_origin": {"completeness_check": 2, "inventory": 2, "other": 1, "unspecified": 1},
        "added_by_completeness_check": 2,
    }


def test_inventory_statistics_without_units():
    assert inventory_statistics(1, [{"title": "x"}])["inventory_units"] == 0


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "workspace"
    for path, text in {
        "src/app.py": "print(1)\n",
        "src/admin.py": "print(2)\n",
        "config/app.yaml": "debug: false\n",
        "package.json": "{}\n",
        "README.md": "# app\n",
        "node_modules/x/index.js": "x\n",
    }.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    (root / "logo.bin").write_bytes(b"\x00\x01")
    return root


def test_build_surface_reports_coverage_and_uncovered_files(workspace):
    surface = build_surface(
        evidence_root=EvidenceRoot(workspace),
        corpus=["/workspace/src/app.py:3 handler", "package.json"],
        inventory=[{"scan_id": 1}],
        max_uncovered=1,
    )
    assert surface["available"] is True
    assert surface["files_total"] == 5
    assert surface["files_covered"] == 2
    assert surface["by_category"]["source"] == {"total": 2, "covered": 1, "coverage_percent": 50.0}
    assert surface["by_category"]["manifest"]["coverage_percent"] == 100.0
    assert surface["by_category"]["test"]["coverage_percent"] is None
    assert surface["uncovered"]["source"] == ["src/admin.py"]
    assert surface["uncovered"]["configuration"] == ["config/app.yaml"]
    assert "documentation" not in surface["uncovered"]
    assert surface["uncovered_counts"] == {"source": 1, "configuration": 1, "manifest": 0, "infrastructure": 0}
    assert surface["uncovered_truncated"] is False
    assert surface["inventory"] == [{"scan_id": 1}]


def test_workspace_digest_identifies_the_snapshot_content(workspace):
    first = workspace_digest(EvidenceRoot(workspace))
    assert first["complete"] is True and first["files"] >= 5 and len(first["sha256"]) == 64
    assert workspace_digest(EvidenceRoot(workspace)) == first
    (workspace / "src" / "app.py").write_text("print(3)\n", encoding="utf-8")
    assert workspace_digest(EvidenceRoot(workspace))["sha256"] != first["sha256"]
    partial = workspace_digest(EvidenceRoot(workspace), max_bytes=12)
    assert partial["complete"] is False and partial["bytes"] <= 12


def test_surface_carries_the_snapshot_digest(workspace):
    surface = build_surface(evidence_root=EvidenceRoot(workspace), corpus=[], inventory=[])
    assert surface["snapshot"] == workspace_digest(EvidenceRoot(workspace))


def test_report_revision_prefers_the_commit_then_the_snapshot_digest():
    snapshot = {"surface": None, "snapshot": {"sha256": "ab" * 32, "complete": True}}
    assert report_revision("abc123", snapshot) == "abc123"
    assert (
        report_revision("LOCAL_SNAPSHOT", snapshot)
        == "local snapshot, revision not recorded (content SHA-256 abababababababab)"
    )
    partial = {"snapshot": {"sha256": "cd" * 32, "complete": False}}
    assert report_revision(None, partial).endswith("cdcdcdcdcdcdcdcd, partial)")
    assert report_revision("LOCAL_SNAPSHOT", None) == "local snapshot, revision not recorded"
    assert report_revision(None, {"available": False}) == "HEAD"
    declared = {"kind": "declared", "commit": "c" * 40}
    assert report_revision("LOCAL_SNAPSHOT", snapshot, declared) == (
        f"{'c' * 40} (local snapshot, declared source commit; content SHA-256 abababababababab)"
    )
    assert report_revision("LOCAL_SNAPSHOT", None, declared) == f"{'c' * 40} (local snapshot, declared source commit)"


def _local(commit=None):
    return {"id": 1, "configuration": {"source_revision": {"commit": commit}} if commit else {}}


def test_member_source_revision_uses_the_commit_local_scans_declare():
    sha = "ab12" * 10
    assert member_source_revision("abc123", [_local()]) == {"kind": "commit", "commit": "abc123"}
    assert member_source_revision("LOCAL_SNAPSHOT", [_local(sha), _local(sha.upper())]) == {
        "kind": "declared",
        "commit": sha,
    }
    assert member_source_revision("LOCAL_SNAPSHOT", [_local(sha[:12]), _local(sha)])["commit"] == sha
    assert member_source_revision("LOCAL_SNAPSHOT", [_local(sha), _local()])["kind"] == "not_recorded"
    assert member_source_revision("LOCAL_SNAPSHOT", [_local(sha), _local("ff" * 20)])["kind"] == "not_recorded"
    assert member_source_revision("LOCAL_SNAPSHOT", [_local("not-hex")])["kind"] == "not_recorded"
    assert member_source_revision("LOCAL_SNAPSHOT", None)["kind"] == "not_recorded"


def test_unrecorded_revision_withholds_assurance():
    established = {
        "established": True,
        "statement": "All 3 applicable ... are fully covered.",
        "reasons": [],
        "scope": "OWASP ASVS 5.0.0 level 1",
        "failing_requirements": 0,
        "meets_level": True,
        "outcome": "No applicable requirement fails; ...",
    }
    assert apply_revision_to_assurance(established, {"kind": "declared", "commit": "c" * 40}) is established
    out = apply_revision_to_assurance(established, {"kind": "not_recorded", "commit": None})
    assert out["established"] is False and out["meets_level"] is False
    assert out["immutable_revision"] is False
    assert "not tied to an immutable revision" in out["reasons"][-1]
    assert out["statement"].endswith("the assessed revision is not recorded.")
    assert "not shown for any identifiable revision" in out["outcome"]


@pytest.mark.parametrize(
    ("configuration", "kind", "established_reason"),
    [({"source_revision": {"commit": "c" * 40}}, "declared", False), ({}, "not_recorded", True)],
)
def test_build_report_names_the_declared_commit_of_local_snapshots(configuration, kind, established_reason):
    report = build_report(
        assessment={
            "id": 1,
            "name": "Local",
            "asvs_level": 1,
            "commit_sha": "LOCAL_SNAPSHOT",
            "repo_full": "local/app",
        },
        member_scans=[{"id": 3}],
        tool_runs=[],
        findings=[],
        requirements=[row("V1.2.4", "pass")],
        catalog=CATALOG,
        surface={"available": False, "reason": "x", "inventory": []},
        jobs=[],
        stage_notes={},
        technology_profile=None,
        evidence_available=True,
        generated_at="2026-01-01T00:00:00Z",
        scans=[{"id": 3, "configuration": configuration}],
    )
    assert report["target"]["source_revision"]["kind"] == kind
    reasons = " ".join(report["assurance"]["reasons"])
    assert ("not tied to an immutable revision" in reasons) is established_reason
    markdown = render_markdown(report)
    if kind == "declared":
        assert f"`{'c' * 40} (local snapshot, declared source commit)`" in markdown
    else:
        assert "`local snapshot, revision not recorded`" in markdown


def test_build_surface_without_evidence_root():
    surface = build_surface(evidence_root=EvidenceRoot(None), corpus=[], inventory=[])
    assert surface == {"available": False, "reason": "evidence workspace is not available", "inventory": []}


# ---------------------------------------------------------------------------
# Assurance statement
# ---------------------------------------------------------------------------

VERIFIED = [{"kind": "location", "path": "src/app.py", "line_start": 3, "verified": True}]


def row(requirement_id, status, *, reason=None, evidence=None):
    return {
        "requirement_id": requirement_id,
        "chapter_id": requirement_id.split(".")[0],
        "status": status,
        "reason": reason,
        "evidence": VERIFIED if evidence is None else evidence,
        "finding_ids": [],
        "decided_by": "model+verified-evidence",
        "rationale": "because | <b>",
    }


def test_assurance_is_established_only_when_everything_is_decided_with_verified_evidence():
    rows = [row("V1.1.1", "pass"), row("V1.1.2", "fail"), row("V1.2.1", "not_applicable")]
    statement = assurance_statement(rows, level=1, evidence_available=True, revision="abc123")
    assert statement["established"] is True
    assert statement["reasons"] == []
    assert statement["statement"].startswith("All 2 applicable OWASP ASVS 5.0.0 level 1 requirements")
    assert "abc123" in statement["statement"]
    assert statement["meets_level"] is False and statement["failing_requirements"] == 1
    assert statement["outcome"] == (
        "1 applicable requirement(s) fail with verified evidence, so the application does not meet OWASP ASVS "
        "5.0.0 level 1."
    )


def test_outcome_says_whether_the_level_is_met():
    passing = assurance_statement(
        [row("V1.1.1", "pass"), row("V1.2.1", "not_applicable")], level=1, evidence_available=True, revision="r"
    )
    assert passing["meets_level"] is True
    assert passing["outcome"].startswith("No applicable requirement fails; within the limits of static analysis")
    undecided = assurance_statement(
        [row("V1.1.1", "pass"), row("V1.1.2", "not_tested", reason="needs_human")],
        level=1,
        evidence_available=True,
        revision="r",
    )
    assert undecided["meets_level"] is False
    assert "conformance with OWASP ASVS 5.0.0 level 1 is not shown" in undecided["outcome"]
    failing = assurance_statement(
        [row("V1.1.1", "fail"), row("V1.1.2", "not_tested", reason="needs_human")],
        level=1,
        evidence_available=True,
        revision="r",
    )
    assert failing["established"] is False and failing["failing_requirements"] == 1


@pytest.mark.parametrize(
    ("rows", "available", "reason"),
    [
        ([], True, "no ASVS level 1 requirement was consolidated"),
        ([row("V1.1.1", "pass")], False, "the engine could not read the workspace"),
        (
            [row("V1.1.1", "pass"), row("V1.1.2", "not_tested", reason="needs_runtime")],
            True,
            "1 applicable requirement(s) are not tested (1 needs runtime verification)",
        ),
        ([row("V1.1.1", "pass", evidence=[])], True, "1 requirement decision(s) lack verified evidence"),
        ([row("V1.1.1", "not_applicable")], True, "every requirement was judged not applicable"),
    ],
)
def test_assurance_is_not_established_with_reasons(rows, available, reason):
    statement = assurance_statement(rows, level=1, evidence_available=available, revision="abc123")
    assert statement["established"] is False
    assert (
        statement["statement"]
        == "Comprehensive assurance is NOT established for OWASP ASVS 5.0.0 level 1 on revision abc123."
    )
    assert any(item.startswith(reason) for item in statement["reasons"])


def test_static_only_decisions_for_runtime_or_human_requirements_do_not_establish_assurance():
    rows = [
        {**row("V1.1.1", "pass"), "needs_human": True, "verification_method": "static"},
        {**row("V1.1.2", "not_applicable"), "needs_runtime": True, "verification_method": None},
        {**row("V1.2.1", "pass"), "verification_method": "static"},
    ]
    statement = assurance_statement(rows, level=1, evidence_available=True, revision="abc123")
    assert statement["established"] is False
    assert statement["static_only_decisions"] == 2
    assert statement["statement"].startswith("Comprehensive assurance is NOT established")
    assert any("rest on static analysis alone" in reason for reason in statement["reasons"])
    human_checked = [{**row("V1.1.1", "pass"), "needs_human": True, "verification_method": "human"}]
    assert assurance_statement(human_checked, level=1, evidence_available=True, revision="r")["established"] is True


def test_requires_review_is_counted_separately():
    rows = [row("V1.1.1", "not_tested", reason="requires_review"), row("V1.1.2", "pass")]
    statement = assurance_statement(rows, level=1, evidence_available=True, revision="abc123")
    assert statement["requires_review"] == 1
    assert any(reason.startswith("1 requirement(s) require review") for reason in statement["reasons"])
    assert any("1 requires review" in reason for reason in statement["reasons"])


def test_status_and_reason_counts():
    rows = [
        row("V1.1.1", "pass"),
        row("V1.1.2", "not_tested", reason="needs_human"),
        row("V1.2.1", "not_tested", reason="needs_human"),
    ]
    assert status_counts(rows) == {"pass": 1, "fail": 0, "not_applicable": 0, "not_tested": 2}
    assert not_tested_counts(rows)["needs_human"] == 2
    assert not_tested_counts(rows)["not_assessed"] == 0


def test_job_statistics_skip_plan_rows_and_sum_tokens():
    jobs = [
        {"stage": "validation", "kind": "plan", "status": "completed"},
        {
            "stage": "validation",
            "kind": "model",
            "status": "completed",
            "attempts": 2,
            "run_time_ms": 50,
            "raw_token_usage": {"input_tokens": 10, "output_tokens": 4, "flag": True},
        },
        {
            "stage": "validation",
            "kind": "model",
            "status": "failed",
            "attempts": 3,
            "run_time_ms": 5,
            "raw_token_usage": {"usage": {"input_tokens": 1}},
        },
        {"stage": "report", "kind": "deterministic", "status": "completed"},
    ]
    stats = {item["stage"]: item for item in job_statistics(jobs)}
    assert stats["validation"]["jobs"] == 2
    assert stats["validation"]["by_status"] == {"completed": 1, "failed": 1}
    assert stats["validation"]["attempts"] == 5
    assert stats["validation"]["tokens"] == {"input_tokens": 11, "output_tokens": 4}
    assert stats["report"]["model_jobs"] == 0


# ---------------------------------------------------------------------------
# Report and markdown
# ---------------------------------------------------------------------------


def finding(identifier, **fields):
    value = {
        "id": identifier,
        "source_kind": "scan_finding",
        "source_scan_id": 3,
        "source_workflow_name": "Entrypoint flows",
        "source_tool_run_id": None,
        "is_canonical": True,
        "canonical_id": identifier,
        "cwe": "CWE-89",
        "cwe_status": "known",
        "finding_class": "vulnerability",
        "asvs_requirements": [],
        "validation_verdict": "confirmed",
        "validation": {"summary": "validated summary", "verified_evidence_count": 1},
        "rank": None,
        "impact_level": None,
        "severity": None,
        "dedupe_method": "singleton",
        "finding": {"title": f"Finding {identifier} | pipe", "file_path": "src/app.py", "line": 5},
    }
    value.update(fields)
    return value


EVIDENCE_SEVERITY = {
    "severity_model": "cvss4_evidence/1",
    "finding_class": "vulnerability",
    "technical_severity": {
        "level": "high",
        "computed_level": "high",
        "method": "cvss4",
        "cvss": {
            "version": "4.0",
            "nomenclature": "CVSS-B",
            "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
            "score": 8.7,
            "severity": "High",
            "macro_vector": "101200",
            "metrics": {"AV": {"value": "N", "justification": "public route"}},
        },
        "cvss_not_applicable": None,
        "rubric_level": None,
        "rubric_justification": None,
        "proposed_level": "high",
        "level_change": None,
        "rated_scenario": "single",
        "chain_finding_ids": [],
        "rated_member_id": 1,
        "member_impact_classes": ["data_access"],
    },
    "exploitability": {
        "attacker_position": "network",
        "privileges_required": "low",
        "user_interaction": "none",
        "preconditions": ["a registered account"],
        "maturity": "unreported",
    },
    "confidence": {
        "level": "medium",
        "model_level": "high",
        "cap_from_validation": "medium",
        "basis": "query built from input",
        "validation_verdict": "confirmed",
        "verified_evidence_count": 2,
    },
    "business_risk": {"level": "unknown", "basis": "no deployment context was supplied", "source": "none"},
    "root_bug": "string-built SQL",
    "summary": "SQL injection",
    "reasoning": "reasoning text",
    "guard_notes": [],
    "review": [],
}


def test_canonical_findings_expose_severity_dimensions_and_the_model_verdict():
    validation = {
        "verdict": "inconclusive",
        "model_verdict": "false_positive",
        "verdict_reason": "insufficient_evidence",
        "model_verdict_reason": "input_validated",
        "nature": "vulnerability",
        "downgrade_reason": "no verified evidence for the rejection",
    }
    section = canonical_findings_section(
        [
            finding(1, severity=EVIDENCE_SEVERITY, validation=validation, validation_verdict="inconclusive"),
            finding(2, severity={"reasoning": "definitions ranker"}),
        ],
        [],
    )
    view = section[0]["severity"]
    assert view["technical"]["cvss"] == {
        "version": "4.0",
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "score": 8.7,
        "severity": "High",
    }
    assert view["technical"]["level"] == "high"
    assert view["exploitability"]["preconditions"] == ["a registered account"]
    assert view["confidence"]["level"] == "medium" and view["confidence"]["model_level"] == "high"
    assert view["business_risk"]["level"] == "unknown"
    assert section[0]["model_verdict"] == "false_positive"
    assert section[0]["model_verdict_reason"] == "input_validated"
    # Rankers that only supply level definitions (and rows stored before 037) have no dimensions.
    assert section[1]["severity"] is None
    assert section[1]["model_verdict"] is None


def test_canonical_findings_carry_provenance_and_sort_by_rank():
    findings = [
        finding(1, rank=2, impact_level="medium"),
        finding(2, rank=1, impact_level="high"),
        finding(3, is_canonical=False, canonical_id=1, source_workflow_name="Other workflow", source_scan_id=4),
        finding(4, is_canonical=False, canonical_id=1, source_kind="tool_finding", source_tool_run_id=9),
        finding(5),
    ]
    section = canonical_findings_section(findings, [{"id": 9, "tool_name": "gitleaks", "tool_version": "8.0"}])
    assert [item["id"] for item in section] == [2, 1, 5]
    assert section[1]["provenance"] == {
        "workflows": ["Entrypoint flows", "Other workflow"],
        "tools": ["gitleaks 8.0"],
        "scan_ids": [3, 4],
        "member_finding_ids": [3, 4],
    }
    assert section[1]["location"] == "src/app.py:5"
    assert section[1]["summary"] == "validated summary"
    assert [(item["id"], item["title"], item["source"]) for item in section[1]["merged_findings"]] == [
        (3, "Finding 3 | pipe", "Other workflow"),
        (4, "Finding 4 | pipe", "gitleaks 8.0"),
    ]
    assert section[0]["merged_findings"] == []


def test_build_report_and_markdown_include_assurance_findings_and_attribution():
    requirements = [row("V1.2.4", "fail"), row("V1.1.1", "not_tested", reason="not_assessed", evidence=[])]
    report = build_report(
        assessment={
            "id": 1,
            "name": "Quarterly <review>",
            "status": "running",
            "asvs_level": 1,
            "commit_sha": "abc123",
            "repo_full": "example/app",
            "model": "model-x",
        },
        member_scans=[{"id": 3, "workflow_name": "Entrypoint flows"}],
        tool_runs=[{"id": 9, "tool_name": "gitleaks", "status": "normalized", "finding_count": 0, "summary": {}}],
        findings=[finding(1), finding(2, is_canonical=False, canonical_id=1, source_workflow_name="Second look")],
        requirements=requirements,
        catalog=CATALOG,
        surface={"available": False, "reason": "x", "inventory": []},
        jobs=[],
        stage_notes={"ranking": {"disabled": True}},
        technology_profile={"summary": "web service"},
        evidence_available=True,
        generated_at="2026-01-01T00:00:00Z",
    )
    assert report["assurance"]["established"] is False
    assert report["requirement_counts"]["fail"] == 1
    assert report["requirement_counts"]["not_tested_by_reason"]["not_assessed"] == 1
    assert report["requirements"][0]["text"].startswith("Verify that data selection")
    assert report["standard"]["level"] == 1
    assert "CC BY-SA 4.0" in report["standard"]["license"]
    assert report["findings"]["by_verdict"] == {"confirmed": 1}
    markdown = render_markdown(report)
    assert "Comprehensive assurance is NOT established" in markdown
    assert "Quarterly &lt;review&gt;" in markdown
    assert "Finding 1 \\| pipe" in markdown
    assert "### Merged duplicates" in markdown
    assert "Outcome: 1 applicable requirement(s) fail with verified evidence" in markdown
    assert "| #1 Finding 1 \\| pipe | Finding 2 \\| pipe | CWE-89 | Second look | src/app.py:5 | - |" in markdown
    assert "### Control-gap groups" not in markdown, "findings without dedupe details render as before"
    assert "because \\| &lt;b&gt;" in markdown
    assert "CC BY-SA 4.0" in markdown
    assert "https://github.com/OWASP/ASVS" in markdown


def test_report_shows_control_gap_groups_related_links_locations_and_review_flags():
    def details(identifier, **extra):
        base = {
            "version": 2,
            "member_ids": [identifier],
            "affected_locations": [],
            "distinct_locations": [f"src/views/v{identifier}.py:10"],
            "impact_classes": ["request_forgery"],
            "cwes": ["CWE-352"],
            "sources": ["scan"],
            "control_gap_group": {"id": "a:gap:1", "control": "anti-forgery tokens", "finding_ids": [1, 2]},
            "related": [],
            "post_check": [],
            "review": False,
        }
        base.update(extra)
        return base

    findings = [
        finding(
            1,
            cwe="CWE-352",
            dedupe_details=details(
                1,
                related=[{"finding_id": 2, "relation": "split_for_review", "reason": "control_gap_instance"}],
                post_check=[{"proposed_ids": [1, 2], "action": "split", "reasons": ["control_gap_instance"]}],
                review=True,
                distinct_locations=["src/views/v1.py:10", "src/views/v1.py:40"],
            ),
        ),
        finding(2, cwe="CWE-352", dedupe_details=details(2)),
        finding(3, dedupe_details={"version": 2, "canonical_id": 1, "cluster_id": "a:1"}),
        finding(4, dedupe_details=None),
    ]
    section = canonical_findings_section(findings, [])
    by_id = {item["id"]: item for item in section}
    assert by_id[1]["dedupe"]["split_reasons"] == ["control_gap_instance"]
    assert by_id[1]["dedupe"]["review"] is True
    assert by_id[3]["dedupe"] is None and by_id[4]["dedupe"] is None
    report = build_report(
        assessment={"id": 1, "name": "x", "status": "completed", "asvs_level": 1},
        member_scans=[],
        tool_runs=[],
        findings=findings,
        requirements=[],
        catalog=CATALOG,
        surface=None,
        jobs=[],
        stage_notes={},
        technology_profile=None,
        evidence_available=True,
        generated_at="2026-01-01T00:00:00Z",
    )
    markdown = render_markdown(report)
    assert "| a:gap:1 | anti-forgery tokens | #1, #2 |" in markdown
    assert "| #1 | #2 | split_for_review | control_gap_instance |" in markdown
    assert "### Affected locations and de-duplication review" in markdown
    assert "src/views/v1.py:10, src/views/v1.py:40" in markdown


def test_report_keeps_rejected_unreachable_unvalidated_and_human_findings_visible():
    findings = [
        finding(
            1,
            validation_verdict="false_positive",
            validation={
                "verdict_reason": "control_present",
                "nature": "vulnerability",
                "verified_evidence_count": 2,
                "verdict_reasoning": "a parameterized query is used",
                "reachable": "yes",
            },
        ),
        finding(
            2,
            validation_verdict="confirmed",
            finding_class="vulnerable_component",
            validation={"verdict_reason": "evidence_verified", "nature": "affected_component", "reachable": "no"},
        ),
        finding(
            3,
            validation_verdict="needs_human",
            validation={"verdict_reason": "intent_undocumented", "intent_question": "Is public read access intended?"},
        ),
        finding(
            4,
            validation_verdict="inconclusive",
            validation={"verdict_reason": "insufficient_evidence", "downgrade_reason": "no verified evidence"},
        ),
        finding(5, validation_verdict=None, validation={"status": "failed", "error": "model timed out"}),
        finding(6, validation_verdict=None, validation=None),
        finding(7, validation_verdict="confirmed", validation={"summary": "stored before verdict reasons"}),
    ]
    jobs = [{"stage": "validation", "kind": "plan", "status": "completed", "output_json": {"skipped_finding_ids": [6]}}]
    report = build_report(
        assessment={"id": 1, "name": "x", "status": "completed", "asvs_level": 1},
        member_scans=[],
        tool_runs=[],
        findings=findings,
        requirements=[],
        catalog=CATALOG,
        surface=None,
        jobs=jobs,
        stage_notes={},
        technology_profile=None,
        evidence_available=True,
        generated_at="2026-01-01T00:00:00Z",
    )
    by_id = {item["id"]: item for item in report["findings"]["items"]}
    assert by_id[5]["not_validated_reason"] == "validation_failed: model timed out"
    assert by_id[6]["not_validated_reason"].startswith("job_limit")
    assert by_id[7]["verdict_reason"] is None
    assert report["findings"]["by_verdict_reason"]["control_present"] == 1
    markdown = render_markdown(report)
    assert "### Rejected as false positives" in markdown
    assert "| #1 Finding 1 \\| pipe | control_present | vulnerability | 2 | src/app.py:5 |" in markdown
    assert "### Unreachable findings" in markdown
    assert "| #2 Finding 2 \\| pipe | confirmed | evidence_verified | affected_component |" in markdown
    assert "| #3 Finding 3 \\| pipe | intent_undocumented | Is public read access intended? |" in markdown
    assert "| #4 Finding 4 \\| pipe | inconclusive | insufficient_evidence | no verified evidence |" in markdown
    assert "### Not validated" in markdown
    disabled = build_report(
        assessment={"id": 1, "asvs_level": 1, "configuration": {"stages": {"validation": False}}},
        member_scans=[],
        tool_runs=[],
        findings=[finding(8, validation_verdict=None, validation=None)],
        requirements=[],
        catalog=CATALOG,
        surface=None,
        jobs=[],
        stage_notes={},
        technology_profile=None,
        evidence_available=True,
        generated_at="2026-01-01T00:00:00Z",
    )
    assert disabled["findings"]["items"][0]["not_validated_reason"].startswith("stage_disabled")


def test_md_cell_escapes_table_breaking_characters():
    assert md_cell("a|b\nc<d>") == "a\\|b c&lt;d&gt;"
    assert md_cell(None) == "-"
    assert md_cell(["x", "y"]) == "x, y"
    assert md_cell("x" * 400).endswith("...")
