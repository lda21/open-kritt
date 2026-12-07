"""Semgrep, dotnet, Checkov, Roslyn/Security Code Scan SARIF, gitleaks SARIF and Trivy image imports.

The fixtures under ``fixtures/assessments/tools`` are hand-written. Their schemas were
checked against the vendors' sources where reachable (semgrep ``semgrep_output_v1.atd``,
NuGet.Client ``ListPackageJsonRenderer``, gitleaks ``report/finding.go``, Checkov
``Record``/``Report``); the SARIF files follow the SARIF 2.1.0 shape and the producer
specific properties (Roslyn rule tags, Semgrep fingerprints) were not verified against
real output. Secret values in them are low-entropy placeholders.
"""

import copy
import json
from pathlib import Path

import pytest

from open_kritt_engine.assessments import tool_imports
from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.tool_imports import (
    MAX_RAW_BYTES,
    ToolImportError,
    dotnet_advisory_id,
    load_raw_json,
    parse_tool_output,
    sanitize_tool_raw,
)

CATALOG = load_catalog()
KNOWN = frozenset({"CWE-79", "CWE-89", "CWE-120", "CWE-798", "CWE-1395"})
FIXTURES = Path(__file__).parent / "fixtures" / "assessments" / "tools"
ROOT = "/work/monorepo"
PLACEHOLDER_SECRET = "placeholder-credential-value-0000"
OTHER_SECRET_TRACES = (PLACEHOLDER_SECRET, "placeholder-metavar-value", "placeholderhash", "dev@example.invalid")


def fixture(name):
    return json.loads((FIXTURES / name).read_text())


def parse(input_format, raw, *, category=None, tool_name=None, tool_version=None, target=None):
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


def everything(result):
    return json.dumps([result.findings, result.summary], sort_keys=True)


def by_rule(result):
    return {finding["original"]["rule_id"]: finding for finding in result.findings}


# ---------------------------------------------------------------------------
# Semgrep
# ---------------------------------------------------------------------------


def test_semgrep_json_findings_keep_tool_reported_fields():
    result = parse("semgrep", fixture("semgrep.json"), target=ROOT)
    assert result.summary["category"] == "sast"
    assert result.summary["tool_version"] == "1.188.0"  # taken from the output
    assert result.summary["skipped"] == {"ignored": 1}
    assert result.summary["files_scanned"] == 4
    assert result.summary["tool_error_count"] == 1
    assert result.summary["finding_count"] == 3

    findings = by_rule(result)
    sqli = findings["csharp.lang.security.sqli.csharp-sqli.csharp-sqli"]
    assert sqli["finding_class"] == "vulnerability"
    assert sqli["cwe"] == "CWE-89" and sqli["cwe_status"] == "known"
    assert sqli["file_path"] == "src/Api/Controllers/UsersController.cs"
    assert sqli["line"] == 42
    assert sqli["evidence_locations"] == ["src/Api/Controllers/UsersController.cs:42-44"]
    assert sqli["confidence"] == "high"
    original = sqli["original"]
    assert original["tool"] == "semgrep" and original["tool_version"] == "1.188.0"
    assert original["category"] == "sast"
    assert original["severity_reported"] == "error" and original["severity"] == "high"
    assert original["owasp"] == ["A03:2021 - Injection"]

    tsx = findings["typescript.react.security.audit.react-dangerouslysetinnerhtml.react-dangerouslysetinnerhtml"]
    assert tsx["file_path"] == "web/src/components/Comment.tsx"
    assert tsx["cwe"] == "CWE-79"
    assert tsx["original"]["severity_reported"] == "warning"


def test_semgrep_json_never_keeps_secret_values_or_source_lines():
    raw = fixture("semgrep.json")
    result = parse("semgrep", raw, target=ROOT)
    secret = by_rule(result)["generic.secrets.security.detected-generic-secret.detected-generic-secret"]
    assert secret["cwe"] == "CWE-798"
    assert secret["finding_class"] == "insecure_configuration"
    assert secret["original"]["category"] == "secrets"
    assert secret["original"]["secret_value"] == "removed at import"
    text = everything(result)
    for trace in OTHER_SECRET_TRACES:
        assert trace not in text
    assert '"lines"' not in text and "metavars" not in text and "secret_hash" not in text

    sanitized, removed = sanitize_tool_raw("semgrep", raw)
    dumped = json.dumps(sanitized)
    for trace in OTHER_SECRET_TRACES:
        assert trace not in dumped
    assert "requires login" not in removed and "NO_VALIDATOR" not in removed
    # Unrelated results keep their own fields untouched.
    assert sanitized["results"][1]["extra"]["fingerprint"] == "requires login"
    # The input is not mutated.
    assert PLACEHOLDER_SECRET in json.dumps(raw)


def test_semgrep_secrets_category_treats_every_result_as_secret_detection():
    result = parse("semgrep", fixture("semgrep.json"), category="secrets", target=ROOT)
    assert {finding["cwe"] for finding in result.findings} == {"CWE-798"}
    assert PLACEHOLDER_SECRET not in everything(result)


@pytest.mark.parametrize("raw", [[], {}, {"results": "x"}, "text", {"version": "1"}])
def test_semgrep_rejects_other_shapes(raw):
    with pytest.raises(ToolImportError):
        parse("semgrep", raw)


def test_semgrep_sarif_and_json_share_a_stable_id():
    from_json = by_rule(parse("semgrep", fixture("semgrep.json"), target=ROOT))
    from_sarif = by_rule(parse("sarif", fixture("semgrep.sarif"), category="sast"))
    rule = "csharp.lang.security.sqli.csharp-sqli.csharp-sqli"
    assert from_json[rule]["original"]["stable_id"] == from_sarif[rule]["original"]["stable_id"]
    sarif = from_sarif[rule]["original"]
    assert sarif["tool"] == "Semgrep OSS" and sarif["tool_version"] == "1.188.0"
    assert sarif["cwes"] == ["CWE-89"]
    assert sarif["tool_fingerprints"]["matchBasedId/v1"].endswith("~0")
    assert "snippet" not in json.dumps(from_sarif[rule])


# ---------------------------------------------------------------------------
# Generic SARIF: Roslyn / Security Code Scan, gitleaks
# ---------------------------------------------------------------------------


def test_roslyn_sarif_paths_cwe_and_suppressions():
    result = parse("sarif", fixture("roslyn.sarif"), category="sast", target=ROOT)
    assert result.summary["skipped"]["suppressed"] == 1
    findings = by_rule(result)
    assert set(findings) == {"SCS0002", "CA3075"}  # SCS0005 is suppressed in source
    scs = findings["SCS0002"]
    assert scs["file_path"] == "src/Api/Data/UserRepository.cs"
    assert scs["cwe"] == "CWE-89"
    assert scs["original"]["tool"] == "Microsoft (R) Visual C# Compiler"
    assert scs["original"]["tool_version"] == "4.12.0"
    assert scs["original"]["severity_reported"] == "warning"
    # Percent-encoded file URIs are decoded.
    assert findings["CA3075"]["file_path"] == "src/Api/My Reports/Import.cs"
    assert findings["CA3075"]["cwe"] == "CWE-unknown"


def test_sarif_without_a_root_keeps_a_relative_path_and_windows_roots_are_stripped():
    raw = fixture("roslyn.sarif")
    raw["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = (
        "file:///C:/Repo/src/Api/Data/UserRepository.cs"
    )
    result = parse("sarif", raw, category="sast", target="C:/Repo")
    assert by_rule(result)["SCS0002"]["file_path"] == "src/Api/Data/UserRepository.cs"


def test_sarif_1_0_is_rejected_with_a_clear_error():
    raw = fixture("roslyn.sarif")
    raw["version"] = "1.0.0"
    with pytest.raises(ToolImportError, match="expected 2.1.0"):
        parse("sarif", raw, category="sast")


def test_gitleaks_sarif_keeps_location_and_rule_only():
    result = parse("sarif", fixture("gitleaks.sarif"), category="secrets")
    (finding,) = result.findings
    assert finding["cwe"] == "CWE-798"
    assert finding["file_path"] == "src/Api/appsettings.json" and finding["line"] == 9
    assert finding["original"]["rule_id"] == "generic-api-key"
    assert finding["original"]["tool_version"] == "v8.30.1"
    text = everything(result)
    for trace in OTHER_SECRET_TRACES:
        assert trace not in text
    assert "0123456789abcdef0123456789abcdef01234567" not in text  # fingerprints are dropped for secret scanners


# ---------------------------------------------------------------------------
# dotnet list package --vulnerable
# ---------------------------------------------------------------------------


def test_dotnet_vulnerable_is_resolved_per_project_with_advisory_ids():
    result = parse("dotnet-vulnerable", fixture("dotnet-list-vulnerable.json"), tool_version="8.0.404", target=ROOT)
    assert result.summary["targets"] == ["src/Api/Api.csproj", "src/Shared/Shared.csproj", "src/Worker/Worker.csproj"]
    assert result.summary["tool_version"] == "8.0.404"  # the report carries only its own schema version
    assert result.summary["report_version"] == 1
    assert len(result.findings) == 3

    api = [f for f in result.findings if f["file_path"] == "src/Api/Api.csproj"]
    assert {f["original"]["advisory_id"] for f in api} == {"GHSA-5crp-9r3c-p9vr", "GHSA-cmhx-cq75-c4mj"}
    regex = next(f for f in api if f["original"]["component"] == "System.Text.RegularExpressions")
    original = regex["original"]
    assert original["ecosystem"] == "nuget" and original["version"] == "4.3.0"
    assert original["project"] == "src/Api" and original["manifest_path"] == "src/Api/Api.csproj"
    assert original["is_direct"] is False
    assert original["target_frameworks"] == ["net8.0", "net6.0"]  # merged, not duplicated
    assert original["severity"] == "moderate" and original["severity_reported"] == "moderate"
    assert original["fixed_version"] == ""  # the tool does not report one: never filled in
    assert original["aliases"] == ["https://github.com/advisories/GHSA-cmhx-cq75-c4mj"]
    assert original["cwes"] == []
    assert regex["cwe"] == "CWE-1395"
    assert regex["file_path"] == regex["evidence_locations"][0] == "src/Api/Api.csproj"
    assert "CVE-" not in everything(result)

    # The same package and advisory in another project is a separate finding with its own id.
    worker = next(f for f in result.findings if f["file_path"] == "src/Worker/Worker.csproj")
    direct = next(f for f in api if f["original"]["component"] == "Newtonsoft.Json")
    assert worker["original"]["stable_id"] != direct["original"]["stable_id"]
    assert direct["original"]["is_direct"] is True


def test_dotnet_advisory_ids_come_from_the_printed_url_only():
    assert dotnet_advisory_id("https://github.com/advisories/GHSA-5CRP-9R3C-P9VR") == "GHSA-5crp-9r3c-p9vr"
    assert dotnet_advisory_id("https://nvd.nist.gov/vuln/detail/cve-2024-12345") == "CVE-2024-12345"
    assert dotnet_advisory_id("https://example.invalid/advisory/42") == "https://example.invalid/advisory/42"
    assert dotnet_advisory_id("") == "unknown-advisory"


def test_dotnet_vulnerable_rejects_unusable_reports():
    good = fixture("dotnet-list-vulnerable.json")
    with pytest.raises(ToolImportError, match="projects array"):
        parse("dotnet-vulnerable", {"version": 1})
    with pytest.raises(ToolImportError, match="projects array"):
        parse("dotnet-vulnerable", [])
    bad_version = {**good, "version": 2}
    with pytest.raises(ToolImportError, match="output version"):
        parse("dotnet-vulnerable", bad_version)
    outdated = {**good, "parameters": "--outdated"}
    with pytest.raises(ToolImportError, match="--vulnerable"):
        parse("dotnet-vulnerable", outdated)


def test_dotnet_problems_are_reported_without_failing_the_run():
    raw = fixture("dotnet-list-vulnerable.json")
    raw["problems"] = [
        {"project": "/work/monorepo/src/Shared/Shared.csproj", "level": "error", "text": "No assets file"}
    ]
    result = parse("dotnet-vulnerable", raw, target=ROOT)
    assert result.summary["problems"] == [{"level": "error", "text": "No assets file"}]
    assert len(result.findings) == 3


# ---------------------------------------------------------------------------
# Checkov
# ---------------------------------------------------------------------------


def test_checkov_frameworks_become_iac_and_secret_findings():
    result = parse("checkov", fixture("checkov.json"))
    assert result.summary["category"] == "iac"
    assert result.summary["tool_version"] == "3.4.14"
    assert result.summary["frameworks"] == ["dockerfile", "secrets", "terraform"]
    assert result.summary["skipped"]["suppressed"] == 1
    findings = by_rule(result)
    terraform = findings["CKV_AWS_20"]
    assert terraform["finding_class"] == "insecure_configuration"
    assert terraform["file_path"] == "infra/main.tf" and terraform["line"] == 3
    assert terraform["evidence_locations"] == ["infra/main.tf:3-9"]
    assert terraform["original"]["resource"] == "aws_s3_bucket.logs"
    assert terraform["original"]["framework"] == "terraform"
    assert terraform["original"]["severity_reported"] == "unknown"  # open-source Checkov reports none
    docker = findings["CKV_DOCKER_3"]
    assert docker["original"]["severity_reported"] == "medium"
    assert docker["file_path"] == "src/Api/Dockerfile"
    secret = findings["CKV_SECRET_6"]
    assert secret["cwe"] == "CWE-798" and secret["original"]["category"] == "secrets"
    assert secret["file_path"] == "infra/vars.tf" and secret["line"] == 2
    text = everything(result)
    assert PLACEHOLDER_SECRET not in text
    assert "f1e2d3c4b5a69788" not in text  # the resource of a secrets check embeds a secret hash
    assert "public-read" not in text  # code blocks are dropped


def test_checkov_single_report_empty_run_and_unsupported_frameworks():
    single = fixture("checkov.json")[0]
    result = parse("checkov", single)
    assert [finding["original"]["rule_id"] for finding in result.findings] == ["CKV_AWS_20"]
    assert parse("checkov", []).findings == []
    sca = {"check_type": "sca_package", "results": {"failed_checks": [{"check_id": "CKV_X"}]}, "summary": {}}
    skipped = parse("checkov", sca)
    assert skipped.findings == [] and skipped.summary["skipped"]["unsupported_framework"] == 1
    for bad in ({"results": {}}, {"check_type": "terraform"}, "x", [{"nope": 1}]):
        with pytest.raises(ToolImportError):
            parse("checkov", bad)


# ---------------------------------------------------------------------------
# Trivy image and containers
# ---------------------------------------------------------------------------


def test_trivy_image_findings_are_container_findings():
    result = parse("trivy", fixture("trivy-image.json"), category="container")
    assert result.summary["artifact_name"] == "example/api:1.0.0"
    assert result.summary["artifact_type"] == "container_image"
    os_package, lang_package = result.findings
    assert os_package["original"]["category"] == "container"
    assert os_package["original"]["aliases"][0] == "DSA-0000-1"
    assert os_package["original"]["fixed_version"] == "1.2.3-2"
    assert os_package["original"]["project"] == ""
    assert os_package["cwe"] == "CWE-120"
    assert os_package["original"]["purl"].startswith("pkg:deb/debian/libexample1@1.2.3-1")
    assert lang_package["original"]["advisory_id"] == "GHSA-5crp-9r3c-p9vr"
    assert lang_package["file_path"] == "app/Api.deps.json"
    # An image report is a container scan even when the run was filed as plain sca.
    assert (
        parse("trivy", fixture("trivy-image.json"), category="sca").findings[0]["original"]["category"] == "container"
    )
    fs = fixture("trivy-image.json")
    fs["ArtifactType"] = "filesystem"
    assert parse("trivy", fs, category="sca").findings[0]["original"]["category"] == "sca"


def test_sarif_container_category_yields_component_findings():
    raw = fixture("semgrep.sarif")
    result = parse("sarif", raw, category="container")
    assert result.findings[0]["finding_class"] == "vulnerable_component"


# ---------------------------------------------------------------------------
# Stable ids, limits and error handling
# ---------------------------------------------------------------------------


def test_stable_id_ignores_tool_version_and_severity_but_not_location():
    base = parse("semgrep", fixture("semgrep.json"), target=ROOT, tool_version="1.0.0")
    raw = fixture("semgrep.json")
    raw["version"] = "9.9.9"
    raw["results"][0]["extra"]["severity"] = "WARNING"
    again = parse("semgrep", raw, target=ROOT)
    assert [f["original"]["stable_id"] for f in base.findings] == [f["original"]["stable_id"] for f in again.findings]
    assert again.summary["tool_version"] == "9.9.9"
    assert base.summary["declared_tool_version"] == "1.0.0"
    raw["results"][0]["start"]["line"] = 43
    moved = parse("semgrep", raw, target=ROOT)
    assert moved.findings[0]["original"]["stable_id"] != base.findings[0]["original"]["stable_id"]
    assert len({f["original"]["stable_id"] for f in base.findings}) == len(base.findings)


def test_finding_cap_marks_the_run_truncated(monkeypatch):
    monkeypatch.setattr(tool_imports, "MAX_FINDINGS_PER_RUN", 2)
    raw = fixture("dotnet-list-vulnerable.json")
    result = parse("dotnet-vulnerable", raw, target=ROOT)
    assert len(result.findings) == 2
    assert result.summary["truncated"] is True and result.summary["findings_total"] == 3


def test_oversized_and_invalid_json_fail_without_echoing_content():
    with pytest.raises(ToolImportError, match="10 MiB"):
        load_raw_json("x" * (MAX_RAW_BYTES + 1))
    with pytest.raises(ToolImportError) as caught:
        load_raw_json(f'{{"Secret": "{PLACEHOLDER_SECRET}"')
    assert PLACEHOLDER_SECRET not in str(caught.value)


@pytest.mark.parametrize(
    ("input_format", "raw"),
    [
        ("gitleaks", {"findings": f"{PLACEHOLDER_SECRET}"}),
        ("gitleaks", {"Secret": PLACEHOLDER_SECRET}),
        ("semgrep", {"results": PLACEHOLDER_SECRET}),
        ("checkov", {"check_type": PLACEHOLDER_SECRET}),
        ("dotnet-vulnerable", {"version": PLACEHOLDER_SECRET, "projects": []}),
        ("sarif", {"version": PLACEHOLDER_SECRET, "runs": []}),
    ],
)
def test_malformed_input_errors_do_not_quote_secrets(input_format, raw):
    with pytest.raises(ToolImportError) as caught:
        parse(input_format, copy.deepcopy(raw), category="secrets" if input_format == "gitleaks" else None)
    # The message may name the version field but never repeats an unbounded value.
    assert len(str(caught.value)) < 300
    if input_format not in {"dotnet-vulnerable", "sarif"}:
        assert PLACEHOLDER_SECRET not in str(caught.value)


def test_non_dict_entries_inside_results_do_not_break_the_parse():
    raw = fixture("semgrep.json")
    raw["results"] = [None, 3, "x", *raw["results"][:1]]
    assert len(parse("semgrep", raw, target=ROOT).findings) == 1
    checkov = fixture("checkov.json")
    checkov[0]["results"]["failed_checks"].insert(0, "junk")
    assert len(parse("checkov", checkov).findings) == 3


# ---------------------------------------------------------------------------
# Trimmed real tool output (fixtures/assessments/tools/real)
#
# Produced by the pinned tools (gitleaks 8.30.1, osv-scanner 2.7.1, trivy 0.77.0, semgrep 1.188.0,
# checkov 3.4.14) run by run-deterministic-tools.sh against a small synthetic monorepo; host paths
# were rewritten to /work/monorepo. The fake credential in the scanned file was redacted by
# gitleaks (--redact) and is not present in any file.
# ---------------------------------------------------------------------------

REAL = FIXTURES / "real"
FAKE_TOKEN_PREFIX = "ghp_"
LABEL = "monorepo"  # what the runner records as the target


def real(name):
    return json.loads((REAL / name).read_text())


def parse_real(input_format, name, category):
    return parse(input_format, real(name), category=category, target=LABEL)


def test_real_gitleaks_report_is_location_only_and_path_is_relative():
    result = parse_real("gitleaks", "gitleaks.json", "secrets")
    (finding,) = result.findings
    assert finding["file_path"] == "src/Api/appsettings.json" and finding["line"] == 3
    assert finding["cwe"] == "CWE-798" and finding["original"]["rule_id"] == "github-pat"
    # gitleaks derives its fingerprint from the scanned path: only the relative form is kept
    assert finding["original"]["fingerprint"] == "src/Api/appsettings.json:github-pat:3"
    assert "/work" not in everything(result) and FAKE_TOKEN_PREFIX not in everything(result)


def test_real_osv_scanner_keeps_ids_versions_fix_and_manifest_per_project():
    result = parse_real("osv-scanner", "osv-scanner.json", "sca")
    assert result.summary["targets"] == ["src/Api/Api.csproj", "src/Api/packages.lock.json", "web/package-lock.json"]
    newtonsoft = [f for f in result.findings if f["original"]["component"] == "Newtonsoft.Json"]
    assert {f["file_path"] for f in newtonsoft} == {"src/Api/Api.csproj", "src/Api/packages.lock.json"}
    first = newtonsoft[0]["original"]
    assert first["advisory_id"] == "GHSA-5crp-9r3c-p9vr" and first["version"] == "12.0.1"
    assert first["fixed_version"] == "13.0.1" and "CVE-2024-21907" in first["aliases"]
    assert first["ecosystem"] == "NuGet"
    lodash = [f for f in result.findings if f["original"]["component"] == "lodash"]
    assert lodash and all(f["file_path"] == "web/package-lock.json" for f in lodash)
    assert "/work" not in everything(result)


def test_real_trivy_fs_and_config_reports():
    fs = parse_real("trivy", "trivy-fs.json", "sca")
    assert fs.summary["tool_version"] == "0.77.0"  # Trivy prints its version in the report
    assert fs.summary["artifact_name"] == "monorepo"  # not the host path
    assert {f["file_path"] for f in fs.findings} == {"src/Api/packages.lock.json", "web/package-lock.json"}
    assert all(f["original"]["fixed_version"] for f in fs.findings)
    config = parse_real("trivy", "trivy-config.json", "iac")
    assert {f["file_path"] for f in config.findings} <= {"infra/main.tf", "src/Api/Dockerfile"}
    assert config.findings and all(f["finding_class"] == "insecure_configuration" for f in config.findings)
    assert "/work" not in everything(fs) + everything(config)


def test_real_semgrep_rule_ids_are_stable_and_cwe_comes_from_metadata():
    result = parse_real("semgrep", "semgrep.json", "sast")
    rules = by_rule(result)
    assert set(rules) == {
        "dockerfile.audit.dockerfile-source-not-pinned",
        "dockerfile.security.missing-user-entrypoint",
        "csharp.lang.security.sqli.csharp-sqli",
        "typescript.react.security.audit.react-dangerouslysetinnerhtml",
    }
    assert rules["csharp.lang.security.sqli.csharp-sqli"]["cwe"] == "CWE-89"
    assert rules["csharp.lang.security.sqli.csharp-sqli"]["file_path"] == "src/Api/Program.cs"
    assert rules["typescript.react.security.audit.react-dangerouslysetinnerhtml"]["cwe"] == "CWE-79"
    assert result.summary["tool_version"] == "1.188.0"
    assert "/work" not in everything(result)


def test_real_checkov_report_with_two_frameworks():
    result = parse_real("checkov", "checkov.json", "iac")
    assert result.summary["frameworks"] == ["dockerfile", "terraform"]
    assert result.summary["tool_version"] == "3.4.14"
    assert {f["file_path"] for f in result.findings} <= {"infra/main.tf", "src/Api/Dockerfile"}
    assert all(f["original"]["rule_id"].startswith("CKV") for f in result.findings)
    assert "/work" not in everything(result)


# ---------------------------------------------------------------------------
# Roslyn: only security-relevant diagnostics are imported, the rest are counted
# ---------------------------------------------------------------------------


def roslyn_with_noise():
    raw = fixture("roslyn.sarif")
    run = raw["runs"][0]

    def result(rule_id, uri="file:///work/monorepo/src/Api/A.cs"):
        return {
            "ruleId": rule_id,
            "level": "warning",
            "message": {"text": f"{rule_id} message"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 3}}}],
        }

    run["results"] += [result("CS8618"), result("CS8618"), result("IDE0051"), result("CA1822"), result("CA5350")]
    run["tool"]["driver"]["rules"].append(
        {"id": "XYZ1", "properties": {"category": "Security"}, "shortDescription": {"text": "custom"}}
    )
    run["results"].append(result("XYZ1"))
    return raw


def test_roslyn_compiler_log_imports_only_security_rules_and_counts_the_rest():
    result = parse("sarif", roslyn_with_noise(), category="sast", target=ROOT)
    assert set(by_rule(result)) == {"SCS0002", "CA3075", "CA5350", "XYZ1"}
    assert result.summary["skipped"]["non_security"] == 4
    assert result.summary["non_security_rules"] == {"CS8618": 2, "CA1822": 1, "IDE0051": 1}


def test_roslyn_filter_is_configurable_and_can_be_switched_off(monkeypatch):
    raw = roslyn_with_noise()
    monkeypatch.setenv("OPENKRITT_SARIF_SECURITY_RULES", "CS86, IDE")
    narrow = parse("sarif", raw, category="sast", target=ROOT)
    # CWE-tagged SCS0002 and Security-category CA3075/XYZ1 are still security; the prefixes add CS86xx and IDE.
    assert {"CS8618", "IDE0051"} <= set(by_rule(narrow))
    assert "CA5350" not in by_rule(narrow) and narrow.summary["non_security_rules"] == {"CA1822": 1, "CA5350": 1}
    monkeypatch.setenv("OPENKRITT_SARIF_COMPILER_FILTER", "off")
    everything_imported = parse("sarif", raw, category="sast", target=ROOT)
    assert "non_security" not in everything_imported.summary["skipped"]
    assert len(everything_imported.findings) == 8  # 2 original + 6 added (SCS0005 is suppressed)


def test_other_sarif_producers_are_not_filtered():
    raw = fixture("semgrep.sarif")
    assert "non_security" not in parse("sarif", raw, category="sast").summary["skipped"]
