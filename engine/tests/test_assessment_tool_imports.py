import json
from pathlib import Path

import pytest

from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.normalize import CONTRACT_FIELDS
from open_kritt_engine.assessments.tool_imports import (
    MAX_RAW_BYTES,
    ToolImportError,
    iter_npm_audit_advisories,
    load_raw_json,
    mask_values,
    npm_advisory_id,
    npm_manifest_path,
    osv_affected_ranges,
    parse_tool_output,
    sanitize_tool_raw,
    tool_finding_identity,
)

CATALOG = load_catalog()
KNOWN = frozenset({"CWE-79", "CWE-89", "CWE-94", "CWE-798", "CWE-1321", "CWE-1395"})
FIXTURES = Path(__file__).parent / "fixtures" / "assessments"
# Low-entropy placeholders: obviously not credentials, but distinctive enough to search for.
PLACEHOLDER_SECRET = "placeholder-credential-value-0000"
PLACEHOLDER_LINE = f'api_key = "{PLACEHOLDER_SECRET}"'


def parse(input_format, raw, *, category=None, tool_name=None, tool_version="1.0.0", target=None):
    return parse_tool_output(
        input_format,
        raw,
        category=category,
        tool_name=tool_name,
        tool_version=tool_version,
        catalog=CATALOG,
        known_cwe_ids=KNOWN,
        target=target,
    )


def assert_contract(finding):
    assert set(CONTRACT_FIELDS) <= set(finding)
    assert finding["cwe_status"] in ("known", "unverified", "invalid")
    assert isinstance(finding["original"], dict)


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------


def sarif_report(results, *, rules=None, version="2.1.0"):
    return {
        "version": version,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "example-sast",
                        "semanticVersion": "2.3.4",
                        "rules": rules
                        if rules is not None
                        else [
                            {
                                "id": "py.sql-injection",
                                "name": "SqlInjection",
                                "shortDescription": {"text": "SQL built from user input"},
                                "fullDescription": {"text": "A query is built by string concatenation."},
                                "help": {"text": "Use parameterized queries."},
                                "defaultConfiguration": {"level": "error"},
                                "properties": {
                                    "tags": ["security", "external/cwe/cwe-089"],
                                    "precision": "very-high",
                                    "security-severity": "8.8",
                                },
                            },
                            {
                                "id": "js.dom-xss",
                                "relationships": [{"target": {"id": "79", "toolComponent": {"name": "CWE"}}}],
                            },
                        ],
                    }
                },
                "artifacts": [{"location": {"uri": "src/app.py"}}],
                "results": results,
            }
        ],
    }


def sarif_result(rule_id, uri, line, **extra):
    result = {
        "ruleId": rule_id,
        "message": {"text": f"finding for {rule_id}"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}],
    }
    result.update(extra)
    return result


def test_sarif_results_become_contract_findings():
    raw = sarif_report(
        [
            sarif_result("py.sql-injection", "file:///repo/src/app.py", 5, ruleIndex=0),
            sarif_result("js.dom-xss", "web/main.js", 12, level="warning"),
            sarif_result("py.sql-injection", "src/other.py", 3, kind="pass"),
            sarif_result("py.sql-injection", "src/other.py", 4, suppressions=[{"kind": "inSource"}]),
        ]
    )
    result = parse("sarif", raw, category="sast", target="/repo")
    assert len(result.findings) == 2
    first, second = result.findings
    for finding in result.findings:
        assert_contract(finding)
    assert first["file_path"] == "src/app.py"
    assert first["line"] == 5
    assert first["cwe"] == "CWE-89"
    assert first["cwe_status"] == "known"
    assert first["confidence"] == "high"
    assert first["finding_class"] == "vulnerability"
    assert first["evidence_locations"] == ["src/app.py:5"]
    assert first["original"]["rule_id"] == "py.sql-injection"
    assert first["original"]["severity"] == "high"
    assert first["original"]["security_severity"] == "8.8"
    assert second["cwe"] == "CWE-79"
    assert second["original"]["severity"] == "medium"
    assert result.summary["skipped"] == {"passed": 1, "suppressed": 1}
    assert result.summary["tools"] == ["example-sast 2.3.4"]
    assert result.summary["finding_count"] == 2
    assert result.summary["category"] == "sast"


def test_sarif_category_controls_class_and_default_cwe():
    raw = sarif_report([sarif_result("custom", "infra/main.tf", 7)], rules=[])
    iac = parse("sarif", raw, category="iac").findings[0]
    assert (iac["finding_class"], iac["cwe"], iac["verification_needed"]) == (
        "insecure_configuration",
        "CWE-unknown",
        "none",
    )
    sca = parse("sarif", raw, category="sca").findings[0]
    assert (sca["finding_class"], sca["cwe"]) == ("vulnerable_component", "CWE-1395")
    other = parse("sarif", raw, category="bogus").findings[0]
    assert other["finding_class"] == "vulnerability"
    assert parse("sarif", raw, category="bogus").summary["category"] == "other"


@pytest.mark.parametrize("raw", [{"runs": "x"}, [], {"version": "2.0.0", "runs": []}])
def test_sarif_malformed_content_is_rejected(raw):
    with pytest.raises(ToolImportError):
        parse("sarif", raw)


def test_sarif_secret_category_drops_messages_snippets_and_fingerprints():
    result = sarif_result(
        "generic-secret",
        "src/settings.py",
        2,
        message={"text": f"Found {PLACEHOLDER_LINE}"},
        partialFingerprints={"primaryLocationLineHash": PLACEHOLDER_SECRET},
    )
    result["locations"][0]["physicalLocation"]["region"]["snippet"] = {"text": PLACEHOLDER_LINE}
    result["locations"][0]["physicalLocation"]["contextRegion"] = {"snippet": {"text": PLACEHOLDER_LINE}}
    raw = sarif_report([result], rules=[{"id": "generic-secret", "fullDescription": {"text": PLACEHOLDER_SECRET}}])
    sanitized, removed = sanitize_tool_raw("sarif", raw, category="secrets")
    assert PLACEHOLDER_SECRET not in json.dumps(sanitized)
    assert removed
    assert PLACEHOLDER_SECRET in json.dumps(raw), "the input must not be mutated"
    parsed = parse("sarif", raw, category="secrets")
    finding = parsed.findings[0]
    assert finding["cwe"] == "CWE-798"
    assert finding["finding_class"] == "insecure_configuration"
    assert PLACEHOLDER_SECRET not in json.dumps(parsed.findings) + json.dumps(parsed.summary)
    assert parsed.summary["secret_fields_removed"] is True


def test_sarif_snippets_are_dropped_for_every_category():
    result = sarif_result("py.sql-injection", "src/app.py", 5)
    result["locations"][0]["physicalLocation"]["region"]["snippet"] = {"text": "query = base + item_id"}
    sanitized, removed = sanitize_tool_raw("sarif", sarif_report([result]), category="sast")
    assert "query = base + item_id" not in json.dumps(sanitized)
    assert removed == set()


# ---------------------------------------------------------------------------
# CycloneDX
# ---------------------------------------------------------------------------


def cyclonedx_report(spec_version="1.5"):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "metadata": {"component": {"bom-ref": "app", "name": "app"}},
        "components": [
            {
                "bom-ref": "pkg:npm/example-parser@1.2.0",
                "name": "example-parser",
                "version": "1.2.0",
                "purl": "pkg:npm/example-parser@1.2.0",
            },
            {
                "bom-ref": "lib-b",
                "group": "org.example",
                "name": "codec",
                "version": "4.0",
                "purl": "pkg:maven/org.example/codec@4.0",
            },
        ],
        "vulnerabilities": [
            {
                "id": "GHSA-2c3x-4f5g-6h7j",
                "references": [{"id": "CVE-2099-0001"}],
                "advisories": [{"url": "https://example.invalid/advisory/1"}],
                "ratings": [{"severity": "medium"}, {"severity": "critical"}],
                "cwes": [1321],
                "description": "Prototype pollution in example-parser",
                "affects": [{"ref": "pkg:npm/example-parser@1.2.0"}, {"ref": "lib-b"}],
            },
            {
                "id": "CVE-2099-0002",
                "analysis": {"state": "not_affected"},
                "affects": [{"ref": "lib-b"}],
            },
            {
                "id": "CVE-2099-0003",
                "affects": [{"ref": "lib-b", "versions": [{"version": "4.0", "status": "unaffected"}]}],
            },
        ],
    }


def test_cyclonedx_vulnerabilities_become_component_findings():
    result = parse("cyclonedx", cyclonedx_report(), target="package-lock.json")
    assert [finding["original"]["component"] for finding in result.findings] == ["example-parser", "org.example/codec"]
    first = result.findings[0]
    assert_contract(first)
    assert first["finding_class"] == "vulnerable_component"
    assert first["cwe"] == "CWE-1321"
    assert first["file_path"] == "package-lock.json"
    assert first["original"]["severity"] == "critical"
    assert first["original"]["ecosystem"] == "npm"
    assert first["original"]["aliases"] == ["CVE-2099-0001", "https://example.invalid/advisory/1"]
    assert result.findings[1]["original"]["ecosystem"] == "maven"
    assert result.findings[1]["cwe"] == "CWE-1321"
    assert result.summary["skipped"] == {"not_affected": 2}
    assert result.summary["category"] == "sca"


@pytest.mark.parametrize("raw", [{"bomFormat": "SPDX"}, cyclonedx_report("1.3"), []])
def test_cyclonedx_malformed_content_is_rejected(raw):
    with pytest.raises(ToolImportError):
        parse("cyclonedx", raw)


# ---------------------------------------------------------------------------
# OSV-Scanner
# ---------------------------------------------------------------------------


def osv_report():
    advisory = {
        "id": "GHSA-2c3x-4f5g-6h7j",
        "aliases": ["CVE-2099-0001"],
        "summary": "Prototype pollution",
        "details": "Crafted keys modify the object prototype.",
        "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-1321"]},
        "affected": [
            {
                "package": {"name": "example-parser", "ecosystem": "npm"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.6"}]}],
            }
        ],
    }
    duplicate = {"id": "CVE-2099-0001", "aliases": ["GHSA-2c3x-4f5g-6h7j"], "database_specific": {"severity": "low"}}
    return {
        "results": [
            {
                "source": {"path": "/src/repo/web/package-lock.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "example-parser", "version": "1.2.0", "ecosystem": "npm"},
                        "vulnerabilities": [advisory, duplicate],
                        "groups": [{"ids": ["CVE-2099-0001", "GHSA-2c3x-4f5g-6h7j"]}],
                    }
                ],
            }
        ]
    }


def test_osv_groups_become_one_finding_per_package_and_group():
    result = parse("osv-scanner", osv_report(), target="/src/repo")
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert_contract(finding)
    assert finding["file_path"] == "web/package-lock.json"
    assert finding["cwe"] == "CWE-1321"
    original = finding["original"]
    assert original["advisory_id"] == "GHSA-2c3x-4f5g-6h7j"
    assert original["aliases"] == ["CVE-2099-0001"]
    assert original["severity"] == "high"
    assert original["fixed_version"] == "1.2.6"
    assert original["affected_ranges"] == [">=0 <1.2.6"]
    assert "1.2.6" in finding["recommendation"]
    assert result.summary["targets"] == ["web/package-lock.json"]


def test_osv_affected_ranges_handles_last_affected_and_other_packages():
    vulnerability = {
        "affected": [
            {"package": {"name": "other"}, "ranges": [{"events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}]},
            {"package": {"name": "pkg"}, "ranges": [{"events": [{"introduced": "1.0"}, {"last_affected": "1.4"}]}]},
        ]
    }
    assert osv_affected_ranges(vulnerability, "pkg") == [">=1.0 <=1.4"]


def test_osv_malformed_content_is_rejected():
    with pytest.raises(ToolImportError):
        parse("osv-scanner", {"packages": []})


# ---------------------------------------------------------------------------
# gitleaks
# ---------------------------------------------------------------------------


def gitleaks_report():
    return [
        {
            "RuleID": "generic-api-key",
            "Description": f"Generic API key near {PLACEHOLDER_SECRET}",
            "File": "/src/repo/config/settings.py",
            "StartLine": 3,
            "EndLine": 3,
            "Secret": PLACEHOLDER_SECRET,
            "Match": PLACEHOLDER_LINE,
            "Line": PLACEHOLDER_LINE,
            "Message": "add settings",
            "Author": "Example Author",
            "Email": "author@example.invalid",
            "Commit": "0123456789abcdef0123456789abcdef01234567",
            "Fingerprint": "0123456789abcdef:config/settings.py:generic-api-key:3",
        }
    ]


def test_gitleaks_findings_keep_location_and_rule_but_never_the_secret():
    raw = gitleaks_report()
    result = parse("gitleaks", raw, target="/src/repo")
    finding = result.findings[0]
    assert_contract(finding)
    assert finding["cwe"] == "CWE-798"
    assert finding["finding_class"] == "insecure_configuration"
    assert finding["file_path"] == "config/settings.py"
    assert finding["evidence_locations"] == ["config/settings.py:3"]
    assert finding["original"]["rule_id"] == "generic-api-key"
    assert finding["original"]["secret_value"] == "removed at import"
    blob = json.dumps(result.findings) + json.dumps(result.summary)
    assert PLACEHOLDER_SECRET not in blob
    assert "Example Author" not in blob
    assert "author@example.invalid" not in blob
    assert result.summary["secret_fields_removed"] is True
    assert raw[0]["Secret"] == PLACEHOLDER_SECRET, "the input must not be mutated"


def test_gitleaks_accepts_report_objects_and_rejects_other_shapes():
    assert len(parse("gitleaks", {"findings": gitleaks_report()}).findings) == 1
    assert parse("gitleaks", []).findings == []
    with pytest.raises(ToolImportError):
        parse("gitleaks", {"leaks": []})


def test_sanitized_gitleaks_raw_masks_values_quoted_elsewhere():
    sanitized, removed = sanitize_tool_raw("gitleaks", gitleaks_report())
    assert PLACEHOLDER_SECRET in removed
    assert "Secret" not in sanitized[0] and "Match" not in sanitized[0] and "Line" not in sanitized[0]
    assert sanitized[0]["Description"] == "Generic API key near [REDACTED]"


# ---------------------------------------------------------------------------
# Trivy
# ---------------------------------------------------------------------------


def trivy_report():
    return {
        "SchemaVersion": 2,
        "ArtifactName": ".",
        "Results": [
            {
                "Target": "web/package-lock.json",
                "Type": "npm",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2099-0001",
                        "PkgName": "example-parser",
                        "InstalledVersion": "1.2.0",
                        "FixedVersion": "1.2.6",
                        "Severity": "HIGH",
                        "Title": "Prototype pollution",
                        "CweIDs": ["CWE-1321"],
                        "PrimaryURL": "https://example.invalid/CVE-2099-0001",
                    }
                ],
            },
            {
                "Target": "deploy/Dockerfile",
                "Type": "dockerfile",
                "MisconfSummary": {"Successes": 10, "Failures": 2},
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "AVDID": "AVD-DS-0002",
                        "Title": "Image user should not be root",
                        "Message": "Specify a non-root USER",
                        "Severity": "HIGH",
                        "Status": "FAIL",
                        "Resolution": "Add a USER instruction",
                        "CauseMetadata": {"StartLine": 1, "EndLine": 4, "Code": {"Lines": [{"Content": "FROM x"}]}},
                    },
                    {"ID": "DS001", "Status": "PASS"},
                ],
            },
            {
                "Target": "config/settings.py",
                "Class": "secret",
                "Secrets": [
                    {
                        "RuleID": "generic-secret",
                        "Category": "Generic",
                        "Title": "Generic secret",
                        "Severity": "CRITICAL",
                        "StartLine": 3,
                        "EndLine": 3,
                        "Match": PLACEHOLDER_LINE,
                        "Code": {"Lines": [{"Content": PLACEHOLDER_LINE}]},
                    }
                ],
            },
        ],
    }


def test_trivy_vulnerabilities_misconfigurations_and_secrets():
    result = parse("trivy", trivy_report())
    kinds = [(finding["finding_class"], finding["cwe"]) for finding in result.findings]
    assert kinds == [
        ("vulnerable_component", "CWE-1321"),
        ("insecure_configuration", "CWE-unknown"),
        ("insecure_configuration", "CWE-798"),
    ]
    component, misconfiguration, secret = result.findings
    assert component["original"]["fixed_version"] == "1.2.6"
    assert component["original"]["severity"] == "high"
    assert component["file_path"] == "web/package-lock.json"
    assert misconfiguration["evidence_locations"] == ["deploy/Dockerfile:1-4"]
    assert misconfiguration["original"]["rule_id"] == "AVD-DS-0002"
    assert secret["file_path"] == "config/settings.py"
    assert PLACEHOLDER_SECRET not in json.dumps(result.findings) + json.dumps(result.summary)
    assert result.summary["skipped"] == {"passed": 1}
    assert result.summary["rule_count"] == 12
    assert result.summary["schema_version"] == 2


def test_trivy_report_without_results_is_accepted():
    assert parse("trivy", {"SchemaVersion": 2, "ArtifactName": "."}).findings == []


@pytest.mark.parametrize("raw", [{"unexpected": True}, {"Results": "x"}, [], {"SchemaVersion": 2, "Results": 5}])
def test_trivy_malformed_content_is_rejected(raw):
    with pytest.raises(ToolImportError):
        parse("trivy", raw)


# ---------------------------------------------------------------------------
# npm audit
# ---------------------------------------------------------------------------


def npm_fixture():
    return json.loads((FIXTURES / "npm-audit-v2.json").read_text(encoding="utf-8"))


def test_npm_audit_emits_one_finding_per_advisory_and_package():
    result = parse("npm-audit", npm_fixture(), tool_name="npm audit", tool_version="10.8.0")
    advisories = [(f["original"]["component"], f["original"]["advisory_id"]) for f in result.findings]
    assert advisories == [
        ("example-parser", "GHSA-2c3x-4f5g-6h7j"),
        ("example-template", "GHSA-9wpq-8vmr-cfgh"),
        ("example-template", "npm-advisory-1003"),
    ]
    for finding in result.findings:
        assert_contract(finding)
        assert finding["finding_class"] == "vulnerable_component"
        assert finding["file_path"] == "package.json"
        assert finding["evidence_locations"] == ["package.json"]
        assert finding["original"]["ecosystem"] == "npm"
        assert finding["original"]["installed_version_known"] is False


def test_npm_audit_maps_cwe_severity_fix_and_metadata():
    parser_finding, template_finding, dos_finding = parse("npm-audit", npm_fixture()).findings
    assert parser_finding["cwe"] == "CWE-1321"
    assert parser_finding["original"]["cwes"] == ["CWE-1321"]
    assert parser_finding["original"]["severity"] == "high"
    assert parser_finding["original"]["version"] == "<1.2.6"
    assert parser_finding["original"]["aliases"] == ["https://github.com/advisories/GHSA-2c3x-4f5g-6h7j"]
    assert parser_finding["original"]["effects"] == ["example-cli"]
    assert parser_finding["original"]["fix_available"] is True
    assert parser_finding["original"]["fixed_version"] == ""
    assert parser_finding["original"]["cvss_score"] == 7.5
    assert template_finding["cwe"] == "CWE-94"
    assert template_finding["original"]["cwes"] == ["CWE-94", "CWE-1336"]
    assert template_finding["original"]["severity"] == "critical"
    assert template_finding["original"]["fixed_version"] == "3.0.1"
    assert template_finding["original"]["is_direct"] is True
    assert "3.0.1" in template_finding["recommendation"]
    assert dos_finding["cwe"] == "CWE-1395"
    assert dos_finding["original"]["severity"] == "moderate"
    assert dos_finding["original"]["aliases"] == []


def test_npm_audit_summary_and_default_category():
    summary = parse("npm-audit", npm_fixture(), target="web/package-lock.json").summary
    assert summary["category"] == "sca"
    assert summary["input_format"] == "npm-audit"
    assert summary["targets"] == ["web/package.json"]
    assert summary["vulnerable_packages"] == 2
    assert summary["dependency_count"] == 16
    assert summary["finding_count"] == 3
    assert summary["secret_fields_removed"] is False


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        (None, "package.json"),
        ("", "package.json"),
        (".", "package.json"),
        ("package-lock.json", "package.json"),
        ("web/package-lock.json", "web/package.json"),
        ("web/npm-shrinkwrap.json", "web/package.json"),
        ("services/api", "services/api/package.json"),
        ("../elsewhere", "package.json"),
    ],
)
def test_npm_manifest_path(target, expected):
    assert npm_manifest_path(target) == expected


def test_npm_advisory_id_prefers_ghsa_from_url():
    assert npm_advisory_id({"url": "https://github.com/advisories/GHSA-2C3X-4F5G-6H7J"}) == "GHSA-2c3x-4f5g-6h7j"
    assert npm_advisory_id({"url": "https://example.invalid/x", "source": 77}) == "npm-advisory-77"
    assert npm_advisory_id({}) == "unknown-advisory"


def test_npm_audit_transitive_string_entries_produce_no_findings():
    raw = npm_fixture()
    pairs = list(iter_npm_audit_advisories(raw))
    assert "example-cli" not in {entry["name"] for entry, _ in pairs}


@pytest.mark.parametrize(
    "raw",
    [
        {"auditReportVersion": 1, "advisories": {}},
        {"auditReportVersion": 2, "vulnerabilities": []},
        {"vulnerabilities": {}},
        [],
    ],
)
def test_npm_audit_malformed_content_is_rejected(raw):
    with pytest.raises(ToolImportError):
        parse("npm-audit", raw)


# ---------------------------------------------------------------------------
# Shared behaviour
# ---------------------------------------------------------------------------


def test_unsupported_format_is_rejected():
    with pytest.raises(ToolImportError):
        parse("csv", {})


def test_tool_finding_identity_reads_original():
    finding = parse("npm-audit", npm_fixture()).findings[0]
    assert tool_finding_identity(finding) == {
        "rule_id": "GHSA-2c3x-4f5g-6h7j",
        "component": "example-parser",
        "version": "<1.2.6",
        "advisory_id": "GHSA-2c3x-4f5g-6h7j",
    }
    assert tool_finding_identity({}) == {"rule_id": "", "component": "", "version": "", "advisory_id": ""}


def test_findings_are_capped_per_run(monkeypatch):
    from open_kritt_engine.assessments import tool_imports

    monkeypatch.setattr(tool_imports, "MAX_FINDINGS_PER_RUN", 2)
    result = parse("npm-audit", npm_fixture())
    assert len(result.findings) == 2
    assert result.summary["truncated"] is True


def test_mask_values_replaces_longest_first():
    assert mask_values({"a": ["xx-secret-yy"]}, {"secret", "xx-secret"}) == {"a": ["[REDACTED]-yy"]}
    assert mask_values("unchanged", set()) == "unchanged"


def test_mask_values_merges_overlapping_and_adjacent_secrets():
    assert mask_values("xxabcdef12ghijyy", {"abcdef12", "ef12ghij"}) == "xx[REDACTED]yy"
    assert mask_values("abcd12345678wxyz", {"abcd1234", "5678wxyz"}) == "[REDACTED]"
    assert mask_values("abcd1234 and abcd1234", {"abcd1234"}) == "[REDACTED] and [REDACTED]"
    assert mask_values(["aaaa", 3, None], {"aaaa"}) == ["[REDACTED]", 3, None]
    assert mask_values("text", {""}) == "text"


def test_mask_values_is_independent_of_secret_order():
    secrets = ["abcdef12", "ef12ghij", "12gh"]
    text = "--abcdef12ghij--12gh--"
    expected = "--[REDACTED]--[REDACTED]--"
    for order in (secrets, list(reversed(secrets)), secrets[1:] + secrets[:1]):
        assert mask_values(text, set(order)) == expected


def test_load_raw_json_accepts_parsed_text_and_bytes_and_enforces_limits():
    assert load_raw_json({"a": 1}) == {"a": 1}
    assert load_raw_json("[1]") == [1]
    assert load_raw_json(b'{"a": 2}') == {"a": 2}
    with pytest.raises(ToolImportError):
        load_raw_json("{nope")
    with pytest.raises(ToolImportError):
        load_raw_json(b" " * (MAX_RAW_BYTES + 1))
    with pytest.raises(ToolImportError):
        load_raw_json(42)
