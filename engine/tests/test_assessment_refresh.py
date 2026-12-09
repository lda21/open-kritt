"""Refresh of a completed assessment: only findings it does not hold yet are processed.

The assessment runs to completion on the in-memory store, its member scan then gains
findings (as a scan continued after its job limit does), the operator requests a
refresh (the backend appends a round to ``configuration.refreshes`` and returns the
assessment to ``pending`` at ``collect``) and the processor runs again. Earlier
verdicts, ranks and section results must be kept and no earlier model work repeated.
"""

from __future__ import annotations

import copy

import pytest
from test_assessment_processor import (
    contract_finding,
    default_harness,
    location,
    make_processor,
    make_store,
    run_until_idle,
    validation_payload,
)

from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.dedupe import refresh_clusters
from open_kritt_engine.assessments.processor import CYBER_SAFETY_BLOCK_MARKER
from open_kritt_engine.assessments.refresh import active_refresh, refresh_history
from open_kritt_engine.assessments.requirements import finding_requirement_ids
from open_kritt_engine.harnesses import HarnessError

VIEWS_SOURCE = """def render(request):
    return "<div>" + request.args["name"] + "</div>"
"""


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    from test_assessment_processor import APP_SOURCE

    (root / "src" / "app.py").write_text(APP_SOURCE)
    (root / "src" / "views.py").write_text(VIEWS_SOURCE)
    (root / "package.json").write_text('{"name": "app"}\n')
    (root / "README.md").write_text("# App\n")
    return root


def xss_finding():
    return contract_finding(
        title="Reflected XSS in render",
        summary="The name parameter is written into HTML without encoding.",
        vulnerability_type="Cross-site scripting",
        cwe="CWE-79",
        file_path="src/views.py",
        line=2,
        evidence_locations=["src/views.py:2"],
        explanation="The request parameter reaches the response body.",
        trigger_flow=["src/views.py:1 render - reads name", "src/views.py:2 render - writes HTML"],
        recommendation="Encode output.",
    )


def validation_responder(prompt, schema, call_index):
    if "views.py" in prompt:
        return validation_payload(
            cwe="CWE-79",
            summary="The name parameter is reflected unencoded.",
            evidence=[location("src/views.py", 2, 'return "<div>" + request.args')],
        )
    return validation_payload()


def harness_for_refresh():
    harness = default_harness()
    harness.responders["validation"] = validation_responder
    return harness


def request_refresh(store, *, job_limit=None, round_number=None):
    """What the backend refresh action does to the assessment row."""

    row = store.assessments[1]
    configuration = copy.deepcopy(row["configuration"] or {})
    rounds = configuration.get("refreshes") or []
    number = round_number or len(rounds) + 1
    rounds.append({"round": number, "state": "requested", "requested_at": "2026-12-08T10:00:00+00:00"})
    configuration["refreshes"] = rounds
    if job_limit is not None:
        configuration["job_limit"] = job_limit
    row.update(configuration=configuration, status="pending", stage="collect", error=None)


def add_vulnerabilities(store, rows):
    store.vulnerabilities[11].extend(rows)


def new_rows():
    return [
        # A new weakness in another file: a new canonical finding.
        {
            "id": 201,
            "scan_id": 11,
            "workflow_id": 9,
            "workflow_name": "external-flow-analysis",
            "dedupe_is_canonical": True,
            "json_answer": xss_finding(),
        },
        # The same finding as the decided SQL injection: joins its cluster without a model job.
        {
            "id": 202,
            "scan_id": 11,
            "workflow_id": 9,
            "workflow_name": "external-flow-analysis",
            "dedupe_is_canonical": True,
            "json_answer": contract_finding(),
        },
        # A scan-level duplicate is never collected.
        {
            "id": 203,
            "scan_id": 11,
            "workflow_id": 9,
            "workflow_name": "external-flow-analysis",
            "dedupe_is_canonical": False,
            "json_answer": xss_finding(),
        },
    ]


def calls_by_stage(harness, start=0):
    out: dict[str, int] = {}
    for call in harness.calls[start:]:
        out[call["stage"]] = out.get(call["stage"], 0) + 1
    return out


def snapshot(store):
    return {
        row["id"]: (row["is_canonical"], row["canonical_id"], row["validation_verdict"], row["rank"], row["cluster_id"])
        for row in store.findings
    }


def test_refresh_processes_only_new_findings_and_keeps_earlier_results(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)
    assert store.assessments[1]["status"] == "completed"
    before = snapshot(store)
    jobs_before = {job["id"]: (job["status"], job.get("output_json")) for job in store.jobs}
    first_calls = len(harness.calls)
    requirement_rows_before = {row["requirement_id"]: row for row in store.requirements[1]}

    add_vulnerabilities(store, new_rows())
    request_refresh(store)
    run_until_idle(processor, store, harness)

    assessment = store.assessments[1]
    assert assessment["status"] == "completed", assessment["error"]
    assert active_refresh(assessment) is None
    assert assessment["configuration"]["refreshes"][0]["state"] == "completed"

    # Nothing decided earlier changed, and no earlier job was rerun or rewritten.
    after = snapshot(store)
    for finding_id, values in before.items():
        assert after[finding_id][:3] == values[:3]
        assert after[finding_id][4] == values[4]
    for job_id, (status, output) in jobs_before.items():
        job = next(job for job in store.jobs if job["id"] == job_id)
        if job["kind"] != "plan":
            assert (job["status"], job.get("output_json")) == (status, output)

    by_source = {row["source_vulnerability_id"]: row for row in store.findings}
    assert 203 not in by_source
    xss, duplicate = by_source[201], by_source[202]
    sqli = next(row for row in store.findings if row["is_canonical"] and row["source_vulnerability_id"] != 201)
    assert xss["is_canonical"] is True
    assert duplicate["is_canonical"] is False and duplicate["canonical_id"] == sqli["id"]
    assert duplicate["dedupe_method"] == "exact"
    assert duplicate["id"] in sqli["dedupe_details"]["member_ids"]

    # Model work of the refresh: one validation and one ranking job for the one new canonical
    # finding, no dedupe job (nothing new is related), no applicability job, and requirement
    # jobs only for the sections the new finding maps to.
    calls = calls_by_stage(harness, first_calls)
    assert calls.get("dedupe", 0) == 0
    assert calls["validation"] == 1
    assert calls["ranking"] == 1
    assert calls.get("applicability", 0) == 0
    catalog = load_catalog()
    sections = {
        catalog.requirement(requirement_id).section_id for requirement_id in finding_requirement_ids(xss, catalog, 1)
    }
    assert 0 < calls["requirements"] <= len(sections)
    total_sections = len([job for job in store.jobs if job["stage"] == "requirements" and job["kind"] == "model"])
    assert calls["requirements"] < total_sections

    # Ranks merged: the earlier order is kept and the new finding has a place in it.
    assert xss["validation_verdict"] == "confirmed"
    assert sorted(row["rank"] for row in store.findings if row["rank"] is not None) == [1, 2]

    # Requirements: the confirmed XSS now fails its requirements; sections that were not
    # re-assessed keep their earlier rows.
    rows = {row["requirement_id"]: row for row in store.requirements[1]}
    xss_requirements = set(finding_requirement_ids(xss, catalog, 1))
    assert any(rows[item]["status"] == "fail" for item in xss_requirements if item in rows)
    unaffected = [item for item, row in requirement_rows_before.items() if row["section_id"] not in sections]
    assert all(rows[item]["status"] == requirement_rows_before[item]["status"] for item in unaffected)

    # The report says what the refresh did.
    report = assessment["report"]
    history = report["refreshes"]
    assert history[0]["round"] == 1
    assert history[0]["stages"]["collect"]["planned"] == 1
    assert history[0]["stages"]["dedupe"]["new_canonical"] == 1
    assert history[0]["stages"]["dedupe"]["joined_existing"] == 1
    assert "## Refresh history" in assessment["report_markdown"]


def severity_snapshot(store):
    return {
        row["id"]: (copy.deepcopy(row["severity"]), row["impact_level"], row["rank"])
        for row in store.findings
        if row["rank"] is not None
    }


def validation_plan(store):
    return next(job for job in store.jobs if job["stage"] == "validation" and job["kind"] == "plan")


def test_refresh_keeps_ranks_of_findings_a_plan_extension_ranked_again(repo, tmp_path):
    """The original run validated its findings late (plan extension) and ranked them again.

    The plan of such a run names them in ``rerank_finding_ids``. A refresh must not drop their
    ranks for it: the refresh ranks only its new findings, so they would stay unranked.
    """

    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)
    assert store.assessments[1]["status"] == "completed"
    before = severity_snapshot(store)
    assert before and all(severity is not None and level for severity, level, _rank in before.values())
    # What a plan extension leaves on the validation plan of an engine without the fix.
    plan = validation_plan(store)
    plan["output_json"] = {**plan["output_json"], "rerank_finding_ids": sorted(before)}

    add_vulnerabilities(store, new_rows())
    request_refresh(store)
    first_calls = len(harness.calls)
    run_until_idle(processor, store, harness)

    assert store.assessments[1]["status"] == "completed", store.assessments[1]["error"]
    after = severity_snapshot(store)
    for finding_id, (severity, level, _rank) in before.items():
        assert finding_id in after, f"finding {finding_id} lost its rank in the refresh"
        assert after[finding_id][:2] == (severity, level)
    new_ranked = set(after) - set(before)
    assert len(new_ranked) == 1
    assert all(after[finding_id][0] is not None and after[finding_id][1] for finding_id in new_ranked)
    assert sorted(rank for _severity, _level, rank in after.values()) == list(range(1, len(after) + 1))
    order = sorted(before, key=lambda finding_id: before[finding_id][2])
    assert sorted(before, key=lambda finding_id: after[finding_id][2]) == order
    # Only the new finding was ranked, and nothing was reset.
    assert calls_by_stage(harness, first_calls)["ranking"] == 1
    entry = next(item for item in validation_plan(store)["output_json"]["refreshes"] if item["round"] == 1)
    assert "ranks_reset_finding_ids" not in entry
    items = {item["id"]: item for item in store.assessments[1]["report"]["findings"]["items"]}
    assert all(items[finding_id]["rank"] is not None and items[finding_id]["impact_level"] for finding_id in after)


def test_refresh_drops_the_rank_of_a_finding_that_is_a_false_positive_now(repo, tmp_path):
    """The one rank a refresh may drop: a ranked finding that validation says is a false positive."""

    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)
    ranked = next(row for row in store.findings if row["rank"] is not None)
    ranked["validation_verdict"] = "false_positive"

    add_vulnerabilities(store, new_rows())
    request_refresh(store)
    run_until_idle(processor, store, harness)

    assert store.assessments[1]["status"] == "completed", store.assessments[1]["error"]
    assert (ranked["rank"], ranked["impact_level"], ranked["severity"]) == (None, None, None)
    entry = next(item for item in validation_plan(store)["output_json"]["refreshes"] if item["round"] == 1)
    assert entry["ranks_reset_finding_ids"] == [ranked["id"]]
    assert sorted(row["rank"] for row in store.findings if row["rank"] is not None) == [1]


def test_refresh_drops_a_not_ranked_note_that_no_longer_holds(repo, tmp_path):
    """An earlier ranking stage left findings unranked and said so; they were ranked since (a repair).

    The report shows the note of the ranking plan, so a refresh that ends with every finding
    ranked must not carry it on.
    """

    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)
    ranking_plan = next(job for job in store.jobs if job["stage"] == "ranking" and job["kind"] == "plan")
    stale = [row["id"] for row in store.findings if row["rank"] is not None]
    ranking_plan["output_json"] = {
        **ranking_plan["output_json"],
        "unranked_finding_ids": stale,
        "note": f"{len(stale)} finding(s) were not ranked: no ranking job was run for it",
    }

    add_vulnerabilities(store, new_rows())
    request_refresh(store)
    run_until_idle(processor, store, harness)

    assert store.assessments[1]["status"] == "completed", store.assessments[1]["error"]
    assert "unranked_finding_ids" not in ranking_plan["output_json"]
    assert "note" not in ranking_plan["output_json"]
    assert "note" not in store.assessments[1]["report"]["stage_notes"].get("ranking", {})
    assert "were not ranked" not in store.assessments[1]["report_markdown"]


def test_refresh_without_new_findings_runs_no_model_job(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)
    first_calls = len(harness.calls)
    before = snapshot(store)

    request_refresh(store)
    run_until_idle(processor, store, harness)

    assert store.assessments[1]["status"] == "completed"
    assert len(harness.calls) == first_calls
    assert snapshot(store) == before
    assert store.assessments[1]["report"]["refreshes"][0]["state"] == "completed"
    assert store.assessments[1]["configuration"]["refreshes"][0]["state"] == "completed"


def test_refresh_job_limit_lists_every_unprocessed_finding(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)
    used = sum(1 for job in store.jobs if job["kind"] == "model")
    first_calls = len(harness.calls)

    add_vulnerabilities(store, new_rows())
    # No room under the limit: nothing new may run, and the report must say so.
    request_refresh(store, job_limit=used)
    run_until_idle(processor, store, harness)

    assessment = store.assessments[1]
    assert assessment["status"] == "completed"
    assert len(harness.calls) == first_calls
    xss = next(row for row in store.findings if row["source_vulnerability_id"] == 201)
    assert xss["validation_verdict"] is None
    stages = assessment["report"]["refreshes"][0]["stages"]
    assert stages["validation"]["skipped_finding_ids"] == [xss["id"]]
    assert stages["validation"]["skipped_reason"] == "job_limit"
    item = next(item for item in assessment["report"]["findings"]["items"] if item["id"] == xss["id"])
    assert item["not_validated_reason"].startswith("job_limit")
    limits = assessment["report"]["job_limits"]
    assert limits["cut"] is True
    assert any(row.get("refresh") == 1 and row["stage"] == "validation" for row in limits["assessment_stages"])
    assert "## Job limits" in assessment["report_markdown"]


def test_blocked_refresh_job_is_never_resent(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)

    add_vulnerabilities(store, new_rows())
    request_refresh(store)
    harness.responders["validation"] = lambda **_: HarnessError("blocked", code="cyber_safety_blocked")
    run_until_idle(processor, store, harness)
    blocked_calls = [call for call in harness.calls if call["stage"] == "validation"]
    assessment = store.assessments[1]
    assert assessment["status"] == "failed"
    job = next(job for job in store.jobs if job["target_key"].startswith("refresh-1:") and job["stage"] == "validation")
    assert CYBER_SAFETY_BLOCK_MARKER in job["error"]

    # Resume as the API does: failed jobs except blocked ones return to pending.
    for row in store.jobs:
        if row["status"] == "failed" and CYBER_SAFETY_BLOCK_MARKER not in (row["error"] or ""):
            row["status"] = "pending"
    assessment.update(status="pending", error=None)
    run_until_idle(processor, store, harness)
    assert len([call for call in harness.calls if call["stage"] == "validation"]) == len(blocked_calls)
    assert store.assessments[1]["status"] == "completed"
    assert store.assessments[1]["configuration"]["refreshes"][0]["state"] == "completed"


def test_second_refresh_round_only_processes_its_own_findings(repo, tmp_path):
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)
    add_vulnerabilities(store, new_rows()[:1])
    request_refresh(store)
    run_until_idle(processor, store, harness)
    after_first = len(harness.calls)
    validations = calls_by_stage(harness).get("validation", 0)

    request_refresh(store)
    run_until_idle(processor, store, harness)
    assert store.assessments[1]["status"] == "completed"
    assert len(harness.calls) == after_first
    assert calls_by_stage(harness)["validation"] == validations
    assert [item["state"] for item in store.assessments[1]["configuration"]["refreshes"]] == ["completed"] * 2


# -- pure helpers ---------------------------------------------------------------------------


def record(finding_id, *, canonical=None, canonical_id=None, path="src/a.py", line=10, cwe="CWE-89", cites=(), **extra):
    finding = contract_finding(
        file_path=path, line=line, cwe=cwe, evidence_locations=[f"{path}:{line}", *cites], **extra
    )
    return {
        "id": finding_id,
        "source_kind": "scan_finding",
        "finding": finding,
        "cwe": cwe,
        "finding_class": "vulnerability",
        "is_canonical": canonical,
        "canonical_id": canonical_id,
        "cluster_id": f"assessment-1:{canonical_id}" if canonical_id else None,
        "dedupe_details": {"member_ids": [finding_id]} if canonical else None,
    }


def test_refresh_clusters_never_merge_decided_clusters_or_replace_a_canonical():
    records = [
        record(1, canonical=True, canonical_id=1, line=10, confidence="low"),
        record(2, canonical=True, canonical_id=2, path="src/b.py", line=10, confidence="low", cites=["src/a.py:10"]),
        # New, higher confidence, same fingerprint as 1: joins 1, which stays canonical.
        record(10, line=11, confidence="high"),
        # New, confirmed by the model together with both decided findings: joins the lower id only.
        record(11, path="src/c.py", line=50, confidence="high", cites=["src/a.py:10"]),
        # New and unrelated: its own cluster.
        record(12, path="src/d.py", line=5, cwe="CWE-22"),
    ]
    fields, extended, notes = refresh_clusters(
        records,
        [10, 11, 12],
        confirmed=[{"ids": [1, 2, 11], "reason": "same root cause"}],
        cluster_prefix="assessment-1",
    )
    assert set(fields) == {10, 11, 12}
    assert (fields[10]["canonical_id"], fields[10]["is_canonical"], fields[10]["dedupe_method"]) == (1, False, "exact")
    assert (fields[11]["canonical_id"], fields[11]["is_canonical"], fields[11]["dedupe_method"]) == (1, False, "llm")
    assert fields[11]["cluster_id"] == "assessment-1:1"
    assert fields[12]["is_canonical"] is True and fields[12]["canonical_id"] == 12
    assert extended == {1: [10, 11]}
    assert notes == [
        {
            "finding_ids": [11],
            "joined": 1,
            "also_linked": [2],
            "reason": "linked to more than one decided cluster; decided clusters are never merged",
        }
    ]


def test_refresh_history_reads_plan_rows():
    configuration = {"refreshes": [{"round": 1, "state": "completed"}]}
    rows = [{"stage": "validation", "output_json": {"refreshes": [{"round": 1, "planned": 2, "skipped": 0}]}}]
    assert refresh_history(configuration, rows) == [
        {"round": 1, "state": "completed", "stages": {"validation": {"planned": 2, "skipped": 0}}}
    ]
