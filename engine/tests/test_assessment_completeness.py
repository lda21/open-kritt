"""Analysis completeness of member scans: accessor, classification, report section and processor wiring."""

import json

import pytest
from test_assessment_processor import (  # noqa: F401 - the autouse fixture applies by import
    APP_SOURCE,
    default_harness,
    make_processor,
    make_store,
    no_runtime_overrides,
    run_until_idle,
)

from open_kritt_engine.assessments.completeness import (
    apply_completeness_to_assurance,
    assessment_completeness,
    completeness_section,
    derived_step_units,
    normalize_unit,
    reported_analysis_completeness,
    scan_completeness,
)
from open_kritt_engine.assessments.report import render_markdown


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text(APP_SOURCE)
    return root


ESTABLISHED = {
    "established": True,
    "statement": "All 3 applicable OWASP ASVS 5.0.0 level 1 requirements were decided ...",
    "reasons": [],
    "scope": "OWASP ASVS 5.0.0 level 1",
    "failing_requirements": 0,
    "meets_level": True,
    "outcome": "No applicable requirement fails; within the limits of static analysis, ...",
}


def scan(**fields):
    return {"id": 11, "status": "completed", "workflow_id": 7, "reasoning": None, "extras": None, **fields}


def unit(status="failed", **fields):
    return {
        "unit_id": "u1",
        "scope": "src/payments",
        "workflow": "coverage",
        "status": status,
        "reason": "harness exited",
        "attempts": 2,
        **fields,
    }


# -- accessor -----------------------------------------------------------------


def test_absent_keys_are_not_reported():
    assert reported_analysis_completeness(scan()) is None
    assert reported_analysis_completeness(scan(reasoning={"code": "rate_limited"}, extras={"ui": 1})) is None


@pytest.mark.parametrize(
    "fields, source",
    [
        ({"analysis_complete": True, "incomplete_units": []}, "scan"),
        ({"reasoning": {"analysis_complete": True, "incomplete_units": []}}, "reasoning"),
        ({"extras": {"analysis_completeness": {"analysis_complete": True, "incomplete_units": []}}}, "extras"),
        ({"configuration": json.dumps({"analysis_complete": True, "incomplete_units": []})}, "configuration"),
    ],
)
def test_accessor_reads_the_plausible_columns(fields, source):
    reported = reported_analysis_completeness(scan(**fields))
    assert reported == {"analysis_complete": True, "incomplete_units": [], "source": source}


def test_accessor_keeps_a_missing_key_unknown():
    reported = reported_analysis_completeness(scan(reasoning={"incomplete_units": [unit()]}))
    assert reported["analysis_complete"] is None and len(reported["incomplete_units"]) == 1
    assert reported_analysis_completeness(scan(reasoning={"analysis_complete": "yes"}))["analysis_complete"] is None


# -- classification -----------------------------------------------------------


def test_complete_scan():
    result = scan_completeness(
        scan(reasoning={"analysis_complete": True, "incomplete_units": []}), workflow_name="coverage", step_gaps=[]
    )
    assert result["status"] == "complete" and result["units"] == [] and result["reported"] is True


def test_absent_keys_mean_unknown_not_complete():
    result = scan_completeness(scan(), workflow_name="coverage", step_gaps=[])
    assert result["status"] == "unknown"
    assert result["reported"] is False
    assert "does not record" in result["signals"][-1]
    # An empty unit list without analysis_complete is still unknown.
    assert scan_completeness(scan(reasoning={"incomplete_units": []}), workflow_name=None, step_gaps=[])["status"] == (
        "unknown"
    )


def test_reported_incomplete_units_including_refused():
    result = scan_completeness(
        scan(
            reasoning={
                "analysis_complete": False,
                "incomplete_units": [
                    unit(),
                    unit("refused", unit_id="u2", scope="src/auth", reason="blocked by provider policy", workflow=None),
                    unit("not_started", unit_id="u3", scope="src/admin", attempts=0),
                    "garbage",
                ],
            }
        ),
        workflow_name="coverage",
        step_gaps=[],
    )
    assert result["status"] == "incomplete"
    assert [(item["unit_id"], item["status"]) for item in result["units"]] == [
        ("u1", "failed"),
        ("u2", "refused"),
        ("u3", "not_started"),
    ]
    assert result["units"][1]["workflow"] == "coverage"
    assert all(item["source"] == "scan_report" for item in result["units"])


def test_analysis_complete_false_without_units_is_incomplete():
    result = scan_completeness(scan(reasoning={"analysis_complete": False}), workflow_name=None, step_gaps=[])
    assert result["status"] == "incomplete" and result["units"] == []


def test_unknown_unit_status_is_kept_as_failed_with_the_reported_status():
    item = normalize_unit(unit("exploded"), source="scan_report")
    assert item["status"] == "failed" and item["reason"].startswith("reported status exploded")
    assert normalize_unit({"status": "failed"}, source="scan_report") is None


def test_failed_and_refused_steps_are_derived_from_step_metadata():
    gaps = [
        {
            "step_id": 4,
            "prev_table": "workflows.step_results",
            "prev_id": 90,
            "repeat_run": None,
            "attempts": 3,
            "refused": False,
            "error": "step failed after 3 attempts: attempt 1: timeout",
            "last_status": "failed",
            "step_name": "Analyse unit",
            "step_depth": 1,
            "workflow_name": None,
            "input_answer": {"unit_id": "billing", "unit_locations": ["src/billing.py:1"]},
        },
        {
            "step_id": 4,
            "prev_table": "workflows.step_results",
            "prev_id": 91,
            "repeat_run": 2,
            "attempts": 1,
            "refused": False,
            "error": "attempt 1: blocked. Diagnostic: cyber_safety_blocked.",
            "last_status": "failed",
            "step_name": None,
            "step_depth": None,
            "workflow_name": "coverage",
            "input_answer": None,
        },
    ]
    units = derived_step_units(gaps, default_workflow="fallback")
    assert [(item["unit_id"], item["status"], item["attempts"]) for item in units] == [
        ("step:4:90", "failed", 3),
        ("step:4:91:r2", "refused", 1),
    ]
    assert units[0]["scope"] == "Analyse unit (depth 1): billing"
    assert units[0]["workflow"] == "fallback"
    assert units[1]["scope"] == "step 4: input workflows.step_results #91"
    result = scan_completeness(
        scan(reasoning={"analysis_complete": True, "incomplete_units": []}), workflow_name="coverage", step_gaps=gaps
    )
    # A scan claiming completeness with failed steps on record is incomplete.
    assert result["status"] == "incomplete" and result["unit_count"] == 2


def test_job_limit_and_non_completed_status_are_incomplete():
    result = scan_completeness(
        scan(status="stopped", reasoning={"code": "job_limit_reached", "limit": 10, "used": 10}),
        workflow_name="coverage",
        step_gaps=[],
    )
    assert result["status"] == "incomplete"
    assert result["units"][0]["status"] == "not_started"
    assert "10 of 10" in result["units"][0]["reason"]
    assert any("status is stopped" in signal for signal in result["signals"])


# -- report section and assurance ---------------------------------------------


def classified(*items):
    return assessment_completeness(list(items))


def test_complete_section_keeps_assurance_but_never_claims_comprehensive_assurance():
    section = completeness_section(
        classified(
            scan_completeness(
                scan(reasoning={"analysis_complete": True, "incomplete_units": []}), workflow_name="w", step_gaps=[]
            )
        )
    )
    assert section["status"] == "complete" and section["requirement_caveat"] is None
    assert "not, on its own, comprehensive security assurance" in section["statement"]
    assurance = apply_completeness_to_assurance(ESTABLISHED, section)
    assert assurance["established"] is True and assurance["coverage_status"] == "complete"


def test_incomplete_section_withholds_assurance_and_lists_units():
    section = completeness_section(
        classified(
            scan_completeness(
                scan(reasoning={"analysis_complete": False, "incomplete_units": [unit("refused")]}),
                workflow_name="w",
                step_gaps=[],
            ),
            scan_completeness(scan(id=12), workflow_name="w2", step_gaps=[]),
        )
    )
    assert section["status"] == "incomplete"
    assert section["incomplete_scan_ids"] == [11] and section["unknown_scan_ids"] == [12]
    assert section["unit_counts"] == {"failed": 0, "not_started": 0, "refused": 1}
    assert section["units"][0]["scan_id"] == 11 and section["units"][0]["scope"] == "src/payments"
    assert "INCOMPLETE" in section["statement"] and "could NOT be established for scan(s) #12" in section["statement"]
    assert "no overall assurance statement" in section["statement"]
    assert section["requirement_caveat"]
    assurance = apply_completeness_to_assurance(ESTABLISHED, section)
    assert assurance["established"] is False and assurance["meets_level"] is False
    assert assurance["statement"].startswith("Comprehensive assurance is NOT established")
    assert "fully covered" not in assurance["statement"]
    assert assurance["reasons"][0].startswith("analysis coverage is incomplete for scan(s) #11")
    assert "is not shown" in assurance["outcome"]


def test_unknown_section_withholds_assurance():
    section = completeness_section(classified(scan_completeness(scan(), workflow_name=None, step_gaps=[])))
    assert section["status"] == "unknown" and section["unknown_scan_ids"] == [11]
    assurance = apply_completeness_to_assurance(ESTABLISHED, section)
    assert assurance["established"] is False
    assert assurance["reasons"][0] == "analysis coverage could not be established for scan(s) #11"
    # Missing completeness data (older assessments) is unknown too.
    assert completeness_section(None)["status"] == "unknown"


def test_failing_outcome_is_kept_when_coverage_is_incomplete():
    section = completeness_section(classified(scan_completeness(scan(), workflow_name=None, step_gaps=[])))
    failing = {**ESTABLISHED, "established": False, "failing_requirements": 2, "outcome": "2 fail."}
    assert apply_completeness_to_assurance(failing, section)["outcome"] == "2 fail."


# -- processor wiring ---------------------------------------------------------


def test_assessment_records_and_reports_incomplete_member_scans(repo, tmp_path):
    store = make_store()
    store.scans[11]["workflow_id"] = 7
    store.scans[11]["reasoning"] = {
        "analysis_complete": False,
        "incomplete_units": [unit("refused", reason="provider | refused <b>")],
    }
    store.workflow_names[7] = "coverage"
    store.analysis_gaps[11] = [
        {
            "step_id": 3,
            "prev_table": None,
            "prev_id": None,
            "repeat_run": None,
            "attempts": 1,
            "refused": False,
            "error": "step failed after 1 attempt: attempt 1: crashed",
            "last_status": "failed",
            "step_name": "Inventory",
            "step_depth": 0,
            "workflow_name": "coverage",
            "input_answer": None,
        }
    ]
    processor, _ = make_processor(store, repo, tmp_path)
    run_until_idle(processor, store, default_harness())

    assessment = store.assessments[1]
    assert assessment["status"] == "completed", assessment["error"]
    collect = next(job for job in store.jobs if job["stage"] == "collect" and job["kind"] == "deterministic")
    stored = collect["output_json"]["completeness"]
    assert stored["scans"][0]["status"] == "incomplete" and stored["scans"][0]["workflow"] == "coverage"
    assert [item["status"] for item in stored["scans"][0]["units"]] == ["refused", "failed"]
    report = assessment["report"]
    assert report["analysis_completeness"]["status"] == "incomplete"
    assert report["analysis_completeness"]["unit_counts"] == {"failed": 1, "not_started": 0, "refused": 1}
    assert report["assurance"]["established"] is False
    assert report["assurance"]["coverage_status"] == "incomplete"
    markdown = assessment["report_markdown"]
    assert "## Analysis completeness" in markdown
    assert "Analysis coverage is INCOMPLETE" in markdown
    assert "> **Caveat:** Analysis coverage is incomplete" in markdown
    assert "provider \\| refused &lt;b&gt;" in markdown
    assert "Inventory (depth 0): workflow input" in markdown
    assert markdown.index("## Analysis completeness") < markdown.index("## Requirement status")


def test_assessment_without_completeness_data_reports_unknown(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    run_until_idle(processor, store, default_harness())
    report = store.assessments[1]["report"]
    assert report["analysis_completeness"]["status"] == "unknown"
    assert "could NOT be established" in render_markdown(report)


def test_report_computes_completeness_when_the_collect_output_has_none(repo, tmp_path):
    store = make_store()
    store.scans[11]["reasoning"] = {"analysis_complete": True, "incomplete_units": []}
    processor, _ = make_processor(store, repo, tmp_path)
    run_until_idle(processor, store, default_harness())
    assert store.assessments[1]["report"]["analysis_completeness"]["status"] == "complete"
    # Simulate an assessment collected before completeness was recorded, then rebuild the report.
    collect = next(job for job in store.jobs if job["stage"] == "collect" and job["kind"] == "deterministic")
    collect["output_json"].pop("completeness")
    report_job = next(job for job in store.jobs if job["stage"] == "report" and job["kind"] == "deterministic")
    processor._run_report(store.assessments[1], report_job)
    assert store.assessments[1]["report"]["analysis_completeness"]["status"] == "complete"


# -- the scan side's own record (engine/open_kritt_engine/unit_outcomes.py) -----


def _scan_side_reasoning(*, job_limited: bool):
    """``scans.reasoning`` exactly as the scan worker writes it."""

    from types import SimpleNamespace

    from open_kritt_engine.unit_outcomes import analysis_record, failed_unit_entry, not_started_entry

    failed = failed_unit_entry(
        {
            "unit": {"unit_id": "inv-3", "unit_scope": "src/payments", "unit_locations": "src/payments/api.py"},
            "step_name": "Analyse unit",
            "step_id": 4,
            "prev_id": 12,
            "repeat_run": 1,
            "error": "invalid_output: answer did not match the schema",
            "attempts": 3,
            "refused": False,
        },
        workflow_name="coverage",
    )
    refused = failed_unit_entry(
        {"unit": {"unit_id": "inv-4"}, "step_name": "Analyse unit", "step_id": 4, "prev_id": 13, "refused": True},
        workflow_name="coverage",
    )
    entries = [failed, refused]
    if job_limited:
        job = SimpleNamespace(
            step=SimpleNamespace(id=4, name="Analyse unit", depth=1),
            state=SimpleNamespace(prev_id=14, output={"unit_id": "inv-5", "unit_scope": "src/admin"}, repeat_run=1),
        )
        entries.append(not_started_entry(job, workflow_name="coverage", reason="the scan's job limit was reached"))
        return {"code": "job_limit_reached", "limit": 5, "used": 5, **analysis_record(entries)}
    return analysis_record(entries)


def test_scan_side_record_is_read_from_reasoning():
    reasoning = _scan_side_reasoning(job_limited=False)
    reported = reported_analysis_completeness(scan(reasoning=reasoning))
    assert reported["source"] == "reasoning"
    assert reported["analysis_complete"] is False
    result = scan_completeness(scan(reasoning=reasoning), workflow_name="coverage", step_gaps=[])
    assert result["status"] == "incomplete"
    assert [(item["unit_id"], item["status"]) for item in result["units"]] == [
        ("inv-3", "failed"),
        ("inv-4", "refused"),
    ]
    assert result["units"][0]["scope"].startswith("src/payments")
    assert result["units"][0]["attempts"] == 3


def test_scan_side_empty_record_is_complete():
    from open_kritt_engine.unit_outcomes import analysis_record

    result = scan_completeness(scan(reasoning=analysis_record([])), workflow_name="coverage", step_gaps=[])
    assert result["status"] == "complete"


def test_job_limited_scan_completed_with_its_not_started_units_has_no_placeholder():
    result = scan_completeness(
        scan(reasoning=_scan_side_reasoning(job_limited=True)), workflow_name="coverage", step_gaps=[]
    )
    assert result["status"] == "incomplete"
    assert [(item["unit_id"], item["status"]) for item in result["units"]] == [
        ("inv-3", "failed"),
        ("inv-4", "refused"),
        ("inv-5", "not_started"),
    ]
    assert "the scan's job limit was reached" in result["signals"]
    assert not any("status is" in signal for signal in result["signals"])


def test_assessment_accepts_a_job_limited_completed_scan_and_marks_it_incomplete(repo, tmp_path):
    store = make_store()
    store.scans[11]["workflow_id"] = 7
    store.scans[11]["status"] = "completed"
    store.scans[11]["reasoning"] = _scan_side_reasoning(job_limited=True)
    store.workflow_names[7] = "coverage"
    processor, _ = make_processor(store, repo, tmp_path)
    run_until_idle(processor, store, default_harness())

    assessment = store.assessments[1]
    assert assessment["status"] == "completed", assessment["error"]
    section = assessment["report"]["analysis_completeness"]
    assert section["status"] == "incomplete"
    assert section["incomplete_scan_ids"] == [11]
    assert section["unit_counts"] == {"failed": 1, "not_started": 1, "refused": 1}
    assert assessment["report"]["assurance"]["established"] is False
    assert "src/admin" in assessment["report_markdown"]


def test_excluded_workflow_is_reported_as_not_analysed(repo, tmp_path):
    # The operator proceeded without a failed member scan: its workflow must appear as not analysed.
    store = make_store(
        configuration={
            "launch": {
                "excluded": [
                    {"scan_id": 12, "workflow": "security-coverage-cryptography", "scan_status": "failed"},
                    "not a mapping",
                ]
            }
        }
    )
    store.scans[11]["status"] = "completed"
    store.scans[11]["reasoning"] = json.dumps({"analysis_complete": True, "incomplete_units": []})
    processor, _ = make_processor(store, repo, tmp_path)
    run_until_idle(processor, store, default_harness())

    assessment = store.assessments[1]
    assert assessment["status"] == "completed", assessment["error"]
    section = assessment["report"]["analysis_completeness"]
    assert section["status"] == "incomplete"
    assert section["incomplete_scan_ids"] == [12]
    excluded = next(row for row in section["scans"] if row["scan_id"] == 12)
    assert excluded["workflow"] == "security-coverage-cryptography"
    assert excluded["unit_counts"]["not_started"] == 1
    assert assessment["report"]["assurance"]["established"] is False
    assert "entire workflow security-coverage-cryptography" in assessment["report_markdown"]


def test_launch_exclusions_tolerate_old_configurations():
    from open_kritt_engine.assessments.completeness import excluded_scan_completeness, launch_exclusions

    assert launch_exclusions(None) == []
    assert launch_exclusions({}) == []
    assert launch_exclusions({"launch": {"excluded": "x"}}) == []
    assert excluded_scan_completeness({"scan_id": "nope"}) is None
    row = excluded_scan_completeness({"scan_id": "5"})
    assert row["status"] == "incomplete" and row["units"][0]["scope"] == "entire workflow scan #5"
