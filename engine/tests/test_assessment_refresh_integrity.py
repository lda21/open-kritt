"""Integrity check of a refresh round, and the status the stored report records.

A refresh round must leave every decision taken before it as it was. The processor takes a
snapshot of the findings when the round starts and compares before the round's report is
stored: a finding the round did not target that lost its rank, severity or level, changed
its verdict or dedupe decision, or disappeared fails the round loudly and keeps the
previous report.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta

from test_assessment_processor import (
    make_processor,
    make_store,
    no_runtime_overrides,  # noqa: F401 - autouse fixture
    run_until_idle,
)
from test_assessment_refresh import add_vulnerabilities, harness_for_refresh, new_rows, request_refresh
from test_assessment_refresh import repo as repo  # noqa: F401 - fixture

from open_kritt_engine.assessments.integrity import (
    SAMPLE_SIZE,
    SNAPSHOT_KEY,
    check_integrity,
    failure_message,
    override_covers,
    severity_hash,
    take_snapshot,
)
from open_kritt_engine.assessments.processor import AssessmentProcessor

# -- pure helpers ---------------------------------------------------------------------------


def finding(finding_id, *, rank=None, level=None, severity=None, verdict="confirmed", canonical=True):
    return {
        "id": finding_id,
        "rank": rank,
        "impact_level": level,
        "severity": severity,
        "validation_verdict": verdict,
        "is_canonical": canonical,
    }


def ranked(finding_id, rank, level="high"):
    return finding(finding_id, rank=rank, level=level, severity={"score": 7.5, "vector": f"v{finding_id}"})


def snap(records):
    return take_snapshot(records, round_number=1, taken_at="2026-12-09T10:00:00+00:00")


def test_unchanged_findings_and_shifted_rank_numbers_pass():
    before = [ranked(1, 1), ranked(2, 2), finding(3), finding(4, canonical=False, verdict=None)]
    snapshot = snap(before)
    # A new finding (5) was inserted between 1 and 2: rank numbers move, nothing is lost.
    after = [ranked(1, 1), {**ranked(2, 3)}, finding(3), finding(4, canonical=False, verdict=None), ranked(5, 2)]
    result = check_integrity(snapshot, after, targets=[5])
    assert result["checked"] and result["passed"]
    assert result["violations"] == 0
    assert (result["findings_before"], result["ranked_before"], result["ranked_now"]) == (4, 2, 3)


def test_lost_rank_severity_and_level_of_an_untargeted_finding_fail():
    before = [ranked(index, index) for index in range(1, 31)]
    snapshot = snap(before)
    after = [finding(index) for index in range(1, 31)]
    result = check_integrity(snapshot, after, targets=[])
    assert result["passed"] is False
    assert result["violations"] == 30
    assert result["lost_rank"] == result["lost_severity"] == result["lost_impact_level"] == 30
    assert len(result["lost_rank_finding_ids"]) == SAMPLE_SIZE
    message = failure_message(2, result)
    assert message.startswith("refresh 2 integrity check failed: 30 finding(s)")
    assert "previous report is kept" in message
    counts = json.loads(message.split("counts=", 1)[1])
    assert counts["lost_rank"] == 30 and counts["ranked_before"] == 30 and counts["ranked_now"] == 0


def test_disappeared_and_changed_decisions_fail():
    before = [ranked(1, 1), ranked(2, 2), ranked(3, 3), finding(4), finding(5, canonical=False)]
    snapshot = snap(before)
    after = [
        ranked(1, 1, level="low"),  # level changed
        {**ranked(2, 2), "severity": {"score": 1.0}},  # severity changed
        {**ranked(3, 3), "validation_verdict": "needs_review"},  # verdict changed, not a target
        finding(5, canonical=True),  # dedupe decision changed; 4 disappeared
    ]
    result = check_integrity(snapshot, after, targets=[])
    assert result["passed"] is False
    assert result["changed_impact_level"] == 1 and result["changed_impact_level_finding_ids"] == [1]
    assert result["changed_severity"] == 1 and result["changed_severity_finding_ids"] == [2]
    assert result["changed_verdict"] == 1 and result["changed_verdict_finding_ids"] == [3]
    assert result["changed_canonical"] == 1 and result["changed_canonical_finding_ids"] == [5]
    assert result["disappeared"] == 1 and result["disappeared_finding_ids"] == [4]
    assert result["violations"] == 5


def test_targets_of_the_round_and_earlier_false_positives_may_change():
    before = [ranked(1, 1), {**ranked(2, 2), "validation_verdict": "false_positive"}, ranked(3, 3), finding(4)]
    snapshot = snap(before)
    after = [
        finding(1, verdict="false_positive"),  # validated again by the round: verdict and rank changed
        finding(2, verdict="false_positive"),  # a false positive before the round: its rank is dropped
        ranked(3, 1),
        ranked(4, 2),  # unranked before, ranked now (decided for the first time)
    ]
    result = check_integrity(snapshot, after, targets=[1])
    assert result["passed"], result
    assert result["changed_as_targets"] == 2
    assert result["decided_for_the_first_time"] == 1


def test_a_false_positive_may_not_change_its_dedupe_decision():
    before = [{**ranked(1, 1), "validation_verdict": "false_positive"}]
    result = check_integrity(snap(before), [finding(1, verdict="false_positive", canonical=False)], targets=[])
    assert result["passed"] is False and result["changed_canonical"] == 1


def test_without_a_snapshot_nothing_is_checked():
    result = check_integrity(None, [ranked(1, 1)], targets=[])
    assert result == {"checked": False, "passed": True, "reason": result["reason"]}
    assert "before the check existed" in result["reason"]


def test_severity_hash_ignores_key_order():
    assert severity_hash({"a": 1, "b": 2}) == severity_hash({"b": 2, "a": 1})
    assert severity_hash(None) is None


# -- processor ------------------------------------------------------------------------------


class DropsRanksInRefresh(AssessmentProcessor):
    """Reproduces the loss of 2026-12-09: a refresh drops every rank at its validation stage."""

    def _reset_stale_ranks(self, conn, assessment_id, *, refresh_round=None):
        super()._reset_stale_ranks(conn, assessment_id, refresh_round=refresh_round)
        if refresh_round is None:
            return
        for record in self.store.load_findings(conn, assessment_id):
            if record.get("rank") is not None:
                self.store.update_finding(conn, int(record["id"]), rank=None, impact_level=None, severity=None)


def collect_job(store, round_number):
    return next(job for job in store.jobs if job["target_key"] == f"refresh-{round_number}:collect")


def test_report_of_a_first_run_and_of_a_refresh_records_the_completed_status(repo, tmp_path):  # noqa: F811
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)
    assessment = store.assessments[1]
    assert assessment["status"] == "completed", assessment["error"]
    assert assessment["report"]["assessment"]["status"] == "completed"
    completed_at = datetime.fromisoformat(assessment["report"]["assessment"]["completed_at"])
    assert completed_at.utcoffset() == timedelta(0)

    add_vulnerabilities(store, new_rows())
    request_refresh(store)
    run_until_idle(processor, store, harness)

    assessment = store.assessments[1]
    assert assessment["status"] == "completed", assessment["error"]
    assert assessment["report"]["assessment"]["status"] == "completed"


def test_a_refresh_that_keeps_its_findings_records_a_passed_check(repo, tmp_path):  # noqa: F811
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)
    ranked_before = sum(1 for row in store.findings if row["rank"] is not None)
    assert ranked_before

    add_vulnerabilities(store, new_rows())
    request_refresh(store)
    run_until_idle(processor, store, harness)

    assessment = store.assessments[1]
    assert assessment["status"] == "completed", assessment["error"]
    integrity = assessment["report"]["refreshes"][0]["integrity"]
    assert integrity["checked"] and integrity["passed"] and integrity["violations"] == 0
    assert integrity["ranked_before"] == ranked_before
    assert integrity["ranked_now"] == ranked_before + 1
    stored = assessment["configuration"]["refreshes"][0]
    assert stored["state"] == "completed" and stored["integrity"]["passed"] is True
    assert "  - Integrity check passed: " in assessment["report_markdown"]
    # The snapshot is dropped once the round is complete; what it collected stays.
    output = collect_job(store, 1)["output_json"]
    assert SNAPSHOT_KEY not in output and output["new_finding_ids"]


def test_a_refresh_that_loses_ranks_fails_and_keeps_the_previous_report(repo, tmp_path):  # noqa: F811
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)
    assert store.assessments[1]["status"] == "completed"
    report_before = copy.deepcopy(store.assessments[1]["report"])
    markdown_before = store.assessments[1]["report_markdown"]
    ranked_before = [row["id"] for row in store.findings if row["rank"] is not None]
    assert ranked_before

    broken = DropsRanksInRefresh(
        store=store,
        config=processor.config,
        catalog=processor.catalog,
        prepare_workspace=processor.prepare_workspace,
        engine_started_at=processor.engine_started_at,
        audit_enabled=False,
    )
    add_vulnerabilities(store, new_rows())
    request_refresh(store)
    run_until_idle(broken, store, harness)

    assessment = store.assessments[1]
    assert assessment["status"] == "failed"
    assert assessment["error"].startswith("refresh 1 integrity check failed:")
    counts = json.loads(assessment["error"].split("counts=", 1)[1])
    assert counts["lost_rank"] == len(ranked_before)
    assert counts["lost_severity"] == counts["lost_impact_level"] == len(ranked_before)
    # No silent completion: the previous report stays and the round is not completed.
    assert assessment["report"] == report_before
    assert assessment["report_markdown"] == markdown_before
    round_1 = assessment["configuration"]["refreshes"][0]
    assert round_1["state"] == "requested"
    assert round_1["integrity"]["passed"] is False
    assert round_1["integrity"]["lost_rank_finding_ids"] == sorted(ranked_before)
    report_job = next(job for job in store.jobs if job["target_key"] == "refresh-1:report")
    assert report_job["status"] == "failed" and "integrity check failed" in report_job["error"]
    # The snapshot stays for the investigation (and for a retry after a repair).
    assert SNAPSHOT_KEY in collect_job(store, 1)["output_json"]


def test_an_acknowledgement_covers_only_the_counts_it_acknowledged():
    failed = {"checked": True, "passed": False, "violations": 2, "lost_rank": 2, "lost_severity": 1}
    counts = {"violations": 2, "lost_rank": 2, "lost_severity": 1}
    assert override_covers({"counts": counts}, failed)
    assert override_covers({"counts": {**counts, "violations": 5, "lost_rank": 5}}, failed)
    # More was lost than the operator saw: the acknowledgement does not cover it.
    assert not override_covers({"counts": {**counts, "lost_severity": 0}}, failed)
    assert not override_covers({"counts": {**counts, "violations": 1}}, failed)
    assert not override_covers(None, failed)
    assert not override_covers({"by": "x"}, failed)


def test_the_failure_message_says_how_to_recover():
    message = failure_message(3, {"violations": 1, "lost_rank": 1})
    assert message.startswith("refresh 3 integrity check failed:")
    assert "restore the assessment's findings from a backup" in message
    assert "/refresh-integrity/acknowledge" in message
    assert json.loads(message.split("counts=", 1)[1]) == {"violations": 1, "lost_rank": 1}


def test_an_acknowledged_failure_completes_the_round_and_a_larger_loss_fails_again(repo, tmp_path):  # noqa: F811
    store = make_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for_refresh()
    run_until_idle(processor, store, harness)
    broken = DropsRanksInRefresh(
        store=store,
        config=processor.config,
        catalog=processor.catalog,
        prepare_workspace=processor.prepare_workspace,
        engine_started_at=processor.engine_started_at,
        audit_enabled=False,
    )
    add_vulnerabilities(store, new_rows())
    request_refresh(store)
    run_until_idle(broken, store, harness)
    assessment = store.assessments[1]
    assert assessment["status"] == "failed"
    integrity = assessment["configuration"]["refreshes"][0]["integrity"]

    def acknowledge(counts):
        # What the backend's acknowledgement records (see backend/src/lib/assessmentRefresh.js).
        override = {"by": "ops", "at": "2026-12-09T12:00:00Z", "reason": "accepted after review", "counts": counts}
        round_1 = assessment["configuration"]["refreshes"][0]
        round_1["integrity"] = {**round_1["integrity"], "overridden": override, "overrides": [override]}
        report_job = next(job for job in store.jobs if job["target_key"] == "refresh-1:report")
        report_job.update(status="pending", error=None)
        assessment.update(status="pending", error=None)

    # Acknowledged counts below what the check finds: the round fails again.
    acknowledge({"violations": integrity["violations"] - 1, "lost_rank": integrity["lost_rank"] - 1})
    run_until_idle(broken, store, harness)
    assert assessment["status"] == "failed"
    assert "override_applied" not in assessment["configuration"]["refreshes"][0]["integrity"]

    acknowledge(
        {key: integrity.get(key, 0) for key in ("violations", "lost_rank", "lost_severity", "lost_impact_level")}
    )
    run_until_idle(broken, store, harness)
    assert assessment["status"] == "completed", assessment["error"]
    round_1 = assessment["configuration"]["refreshes"][0]
    assert round_1["state"] == "completed"
    assert round_1["integrity"]["override_applied"] is True and round_1["integrity"]["passed"] is False
    assert "Integrity failure acknowledged by ops" in assessment["report_markdown"]
