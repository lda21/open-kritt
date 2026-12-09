"""A stage plan cut by the assessment job limit is extended once the limit is raised."""

import pytest
from assessment_fakes import FakeHarness
from test_assessment_parallel_ranking import (
    assert_ranked_once,
    evidence_responder,
    ranking_jobs,
    ranking_store,
    record,
)
from test_assessment_processor import APP_SOURCE, make_processor, validation_payload

from open_kritt_engine.assessments import processor as processor_module
from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.processor import PLAN_KEY
from open_kritt_engine.assessments.ranking import ranking_candidates


@pytest.fixture(autouse=True)
def runtime(monkeypatch):
    monkeypatch.setattr(processor_module, "image_workspace_enabled", lambda **_: False)
    monkeypatch.setenv("ENGINE_RETRY_COUNT", "2")
    monkeypatch.setenv("ENGINE_CYBER_SAFETY_RETRY_COUNT", "0")
    monkeypatch.delenv("ENGINE_ASSESSMENT_RANKING_GUARD_RETRIES", raising=False)
    monkeypatch.delenv("ENGINE_POST_PROCESS_MAX_INPUT_CHARS", raising=False)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text(APP_SOURCE)
    return root


def plan_of(store, stage):
    return next(job for job in store.jobs if job["stage"] == stage and job["kind"] == "plan")


def cut_store(count=70, *, ranked=20, job_limit=6):
    """In its ranking stage; the job limit left validation unplanned and cut the ranking plan."""

    records = [record(validation_verdict=None, validation=None, cluster_id=f"c{index}") for index in range(count)]
    store, ids = ranking_store(0, records=records, planned=2, ranked=ranked)
    store.assessments[1]["configuration"] = {"job_limit": job_limit, "stages": {"requirements": False}}
    plan_of(store, "ranking")["output_json"] = {
        "planned": 2,
        "skipped": 1,
        "skipped_reason": "job_limit",
        "budget": 2,
        "remaining": 2,
    }
    with store.connect() as conn:
        store.insert_jobs(
            conn,
            1,
            "validation",
            [
                {
                    "target_key": PLAN_KEY,
                    "kind": "plan",
                    "status": "completed",
                    "output_json": {
                        "planned": 0,
                        "planned_findings": 0,
                        "skipped": count,
                        "skipped_finding_ids": list(ids),
                        "skipped_reason": "job_limit",
                        "budget": 0,
                        "remaining": 2,
                    },
                }
            ],
        )
        # Three model jobs of earlier stages, so the limit of 6 is used up with the ranking jobs.
        store.insert_jobs(
            conn,
            1,
            "dedupe",
            [{"target_key": f"block-{index}", "kind": "model", "status": "completed"} for index in range(3)],
        )
    return store, ids


def harness_for(false_positives=()):
    def validation(prompt, schema, call_index):
        verdict = (
            "false_positive" if any(f'"title":"FP {value}"' in prompt for value in false_positives) else "confirmed"
        )
        return validation_payload(verdict)

    return FakeHarness(responders={"validation": validation, "ranking": evidence_responder})


def run_until_stage(processor, store, harness, stage, *, limit=600):
    for _ in range(limit):
        if store.assessments[1]["stage"] == stage:
            return
        assert store.assessments[1]["status"] == "running", store.assessments[1]["error"]
        processor.process_once({"id": 1}, lambda selection: harness)
    raise AssertionError(f"the assessment did not reach {stage}")


def test_a_cut_plan_is_left_alone_while_the_limit_is_unchanged(repo, tmp_path):
    store, ids = cut_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for()

    run_until_stage(processor, store, harness, "applicability")

    assert not [call for call in harness.calls if call["stage"] == "validation"]
    assert [job for job in store.jobs if job["stage"] == "validation" and job["kind"] == "model"] == []
    assert len(ranking_jobs(store)) == 3  # batch-0000 and the two planned
    assert plan_of(store, "ranking")["output_json"]["skipped"] == 1
    assert_ranked_once(store, unranked=ids[60:])
    assert plan_of(store, "ranking")["output_json"]["unranked_finding_ids"] == ids[60:]


def test_raising_the_limit_validates_everything_and_ranks_again_what_was_ranked_unvalidated(repo, tmp_path):
    store, ids = cut_store()
    false_positive, ranked_false_positive = ids[45], ids[3]
    for row in store.findings:
        if row["id"] in (false_positive, ranked_false_positive):
            row["finding"]["title"] = f"FP {row['id']}"
    before = {row["id"]: (row["cluster_id"], row["is_canonical"], row["fingerprint"]) for row in store.findings}
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for(false_positives=(false_positive, ranked_false_positive))

    # Under the old limit one ranking batch runs: twenty more findings are ranked without validation.
    processor.process_once({"id": 1}, lambda selection: harness)
    assert sum(1 for row in store.findings if row["rank"] is not None) == 40

    store.assessments[1]["configuration"]["job_limit"] = 5000
    processor.process_once({"id": 1}, lambda selection: harness)

    # The assessment went back to validation with a job for every canonical finding.
    assert store.assessments[1]["stage"] == "validation"
    validation_plan = plan_of(store, "validation")["output_json"]
    assert validation_plan["planned"] == 70 and validation_plan["skipped"] == 0
    assert validation_plan["skipped_reason"] is None and validation_plan["skipped_finding_ids"] == []
    assert validation_plan["extensions"][0]["job_limit"] == 5000 and validation_plan["extensions"][0]["added"] == 70
    pending_ranking = len(ranking_jobs(store, "pending"))

    run_until_stage(processor, store, harness, "ranking")
    # Ranking jobs waited; every finding has a verdict; ranks given without validation were dropped.
    assert len(ranking_jobs(store, "pending")) == pending_ranking
    assert all(row["validation_verdict"] for row in store.findings)
    assert all(row["rank"] is None and row["severity"] is None for row in store.findings)
    assert len(plan_of(store, "validation")["output_json"]["ranks_reset_finding_ids"]) == 40
    # The list of findings to rank again is used up: a later validation must not drop these ranks again.
    assert "rerank_finding_ids" not in plan_of(store, "validation")["output_json"]

    run_until_stage(processor, store, harness, "applicability")

    assert store.assessments[1]["status"] == "running"
    validated = [call for call in harness.calls if call["stage"] == "validation"]
    assert len(validated) == 70
    in_order = assert_ranked_once(store)
    assert len(in_order) == 68
    for row in store.findings:
        if row["id"] in (false_positive, ranked_false_positive):
            assert row["validation_verdict"] == "false_positive" and row["rank"] is None
        else:
            assert row["severity"]["confidence"]["validation_verdict"] == "confirmed"
    assert [row["id"] for row in ranking_candidates(store.findings) if row["rank"] is None] == []
    ranking_plan = plan_of(store, "ranking")["output_json"]
    assert ranking_plan["skipped"] == 0 and ranking_plan["skipped_reason"] is None
    assert "unranked_finding_ids" not in ranking_plan
    assert not ranking_jobs(store, "failed")
    # Dedupe results are untouched.
    assert before == {row["id"]: (row["cluster_id"], row["is_canonical"], row["fingerprint"]) for row in store.findings}
    assert len([job for job in store.jobs if job["stage"] == "dedupe"]) == 3


def test_a_limit_raised_too_little_plans_what_fits_and_stays_cut(repo, tmp_path):
    store, ids = cut_store()
    processor, _ = make_processor(store, repo, tmp_path)
    harness = harness_for()
    # Six jobs exist; four ranking batches are kept back for seventy findings: room for ten validations.
    store.assessments[1]["configuration"]["job_limit"] = 20

    processor.process_once({"id": 1}, lambda selection: harness)

    plan = plan_of(store, "validation")["output_json"]
    assert plan["planned"] == 10 and plan["skipped"] == 60 and plan["skipped_reason"] == "job_limit"
    assert len(plan["skipped_finding_ids"]) == 60
    assert store.assessments[1]["stage"] == "validation"
    run_until_stage(processor, store, harness, "applicability")
    # No further extension without room; the report inputs say what was not validated or ranked.
    assert len([call for call in harness.calls if call["stage"] == "validation"]) == 10
    assert plan_of(store, "validation")["output_json"]["skipped"] == 60
    assert len(plan_of(store, "validation")["output_json"]["extensions"]) == 1


def test_requirements_plan_is_extended_in_its_own_stage(repo, tmp_path):
    store, _ = cut_store(count=1, ranked=0)
    sections = load_catalog().sections(1)
    store.assessments[1].update(stage="requirements", configuration={"job_limit": 5000})
    for stage in ("validation", "ranking"):
        plan_of(store, stage)["output_json"].update(skipped=0, skipped_reason=None)
    with store.connect() as conn:
        store.insert_jobs(
            conn,
            1,
            "requirements",
            [
                {
                    "target_key": PLAN_KEY,
                    "kind": "plan",
                    "status": "completed",
                    "output_json": {
                        "planned": 1,
                        "skipped": len(sections) - 1,
                        "skipped_section_ids": [section["section_id"] for section in sections[1:]],
                        "skipped_reason": "job_limit",
                    },
                },
                {
                    "target_key": f"section-{sections[0]['section_id']}",
                    "kind": "model",
                    "status": "completed",
                    "target": {"section_id": sections[0]["section_id"]},
                },
            ],
        )
    processor, _ = make_processor(store, repo, tmp_path)

    assert processor.process_once({"id": 1}, lambda selection: FakeHarness())

    jobs = [job for job in store.jobs if job["stage"] == "requirements" and job["kind"] == "model"]
    assert sorted(job["target"]["section_id"] for job in jobs) == sorted(section["section_id"] for section in sections)
    plan = plan_of(store, "requirements")["output_json"]
    assert plan["planned"] == len(sections) and plan["skipped"] == 0 and plan["skipped_section_ids"] == []
    assert store.assessments[1]["stage"] == "requirements"


def _job_holding(store, finding_ids):
    job = ranking_jobs(store, "pending")[0]
    job.update(status="running", target={**job["target"], "finding_ids": list(finding_ids)})
    return job


@pytest.mark.parametrize("change", ["validated", "false_positive", "back_in_validation"])
def test_a_ranking_result_decided_on_outdated_facts_is_not_stored(repo, tmp_path, change):
    """A ranking job that ran across a validation does not store the levels it decided before it."""

    store, ids = cut_store(ranked=0)
    processor, _ = make_processor(store, repo, tmp_path)
    targets = ids[:5]
    job = _job_holding(store, targets)
    spec = processor._ranking_spec(store.assessments[1], job, processor_module.EvidenceRoot(None))
    changed = ids[1]
    row = next(row for row in store.findings if row["id"] == changed)
    if change == "validated":
        row.update(validation_verdict="confirmed", validation={"reachable": "yes"})
    elif change == "false_positive":
        row.update(validation_verdict="false_positive", validation={"reachable": "no"})
    else:
        store.assessments[1]["stage"] = "validation"
    updates = [
        {"id": finding_id, "rank": rank, "impact_level": "high", "severity": {"root_bug": "b"}}
        for rank, finding_id in enumerate(targets, start=1)
    ]
    output = {"updates": updates}
    with store.connect() as conn:
        spec.apply(conn, output)

    ranks = {row["id"]: row["rank"] for row in store.findings}
    if change == "back_in_validation":
        assert output["stale_targets"] == sorted(targets)
        assert all(ranks[finding_id] is None for finding_id in targets)
    else:
        assert output["stale_targets"] == [changed]
        assert ranks[changed] is None
        assert sorted(ranks[finding_id] for finding_id in targets if finding_id != changed) == [1, 2, 3, 4]
