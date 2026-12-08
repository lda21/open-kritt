"""Assessment ranking: parallel batches, input budget, re-pooling of failed batches, guard retries."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from assessment_fakes import FakeHarness, InMemoryAssessmentStore
from test_assessment_processor import APP_SOURCE, contract_finding, make_processor

from open_kritt_engine.assessments import processor as processor_module
from open_kritt_engine.assessments.cvss4 import score_base_metrics
from open_kritt_engine.assessments.processor import (
    CYBER_SAFETY_BLOCK_MARKER,
    EVENT_RANKING_GUARDS_RESOLVED,
    PLAN_KEY,
)
from open_kritt_engine.assessments.ranking import (
    LEVEL_ORDER,
    RANKING_BATCH_SIZE,
    RANKING_MAX_TARGET_FAILURES,
    check_ranking_output,
    fit_ranking_prompt,
    free_batches_needed,
    job_target_ids,
    merge_batch_into_current,
    next_free_batch,
    ranking_candidates,
    ranking_pool,
)
from open_kritt_engine.assessments.severity import (
    check_evidence_ranking_output,
    evidence_ranking_schema,
    fit_evidence_ranking_prompt,
)
from open_kritt_engine.harnesses import HarnessError
from open_kritt_engine.input_budget import EVENT_INPUT_BUDGET_APPLIED, TRUNCATION_MARKER, prompt_size

VECTORS = {
    "critical": "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    "medium": "AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    "low": "AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
}


def band(vector):
    severity = score_base_metrics(dict(part.split(":") for part in vector.split("/"))).severity
    return "informational" if severity == "none" else severity


def vector_for(finding_id):
    return list(VECTORS.values())[finding_id % len(VECTORS)]


def evidence_item(finding_id, rank, *, proposed=None):
    vector = vector_for(finding_id)
    return {
        "id": finding_id,
        "rank": rank,
        "finding_class": "vulnerability",
        "rated_member_id": finding_id,
        "rated_scenario": "single",
        "chain_finding_ids": [],
        "basis": "cvss",
        "cvss_metrics": [
            {"metric": part.split(":")[0], "value": part.split(":")[1], "justification": "from the cited code"}
            for part in vector.split("/")
        ],
        "cvss_not_applicable": {"category": "", "reason": ""},
        "rubric_level": "",
        "rubric_justification": "",
        "proposed_level": proposed or band(vector),
        "level_change": {"category": "none", "reason": "", "evidence": []},
        "exploitability": {
            "attacker_position": "remote_unauthenticated",
            "privileges_required": "none",
            "user_interaction": "none",
            "preconditions": [],
            "maturity": "likely",
        },
        "confidence": {"level": "high", "basis": "confirmed"},
        "business_risk": {"level": "unknown", "basis": ""},
        "root_bug": "string-built query",
        "summary": "SQL injection",
        "reasoning": "reachable injection",
    }


def target_ids_of(prompt):
    line = prompt.split("Target findings JSON:", 1)[1].strip().split("\n", 1)[0]
    return [int(item["id"]) for item in json.loads(line)]


def anchor_ids_of(prompt):
    line = prompt.split("Ranked anchors JSON (current", 1)[1].split("\n", 2)[1]
    return [int(item["id"]) for item in json.loads(line)]


def evidence_responder(prompt, schema=None, call_index=0, *, proposed=None):
    targets = target_ids_of(prompt)
    return {
        "_kritt_extractor_helper": True,
        # Targets go to the end of the shown list, in reverse id order.
        "rankings": [
            evidence_item(finding_id, len(anchor_ids_of(prompt)) + index, proposed=proposed)
            for index, finding_id in enumerate(sorted(targets, reverse=True), start=1)
        ],
    }


def record(text_chars=0, **overrides):
    filler = "x" * text_chars
    row = {
        "source_kind": "scan_finding",
        "finding": contract_finding(
            summary="The item id is concatenated into a SQL query." + filler,
            attack_scenario="Send a crafted id." + filler,
            trigger_flow="request -> query" + filler,
        ),
        "fingerprint": "f",
        "is_canonical": True,
        "finding_class": "vulnerability",
        "cwe": "CWE-89",
        "cwe_status": "known",
        "asvs_requirements": [],
        "validation_verdict": "confirmed",
        "validation": {"reachable": "yes", "verified_evidence_count": 1, "verdict_reasoning": "traced" + filler},
    }
    row.update(overrides)
    return row


def ranking_store(count, *, planned=None, ranked=0, scoring="cvss4_evidence", text_chars=0, records=None):
    """An assessment in its ranking stage with ``count`` canonical findings and a stage plan."""

    store = InMemoryAssessmentStore()
    store.scans[11] = {"id": 11, "status": "completed", "repo_full": "example/app", "commit_sha": "abc123"}
    store.rankers.append({"id": 6, "name": "Neutral severity v2", "content": "rubric", "scoring": scoring})
    store.add_assessment(id=1, scan_ids=[11], stage="ranking", status="running")
    with store.connect() as conn:
        ids = store.insert_findings(conn, 1, records or [record(text_chars) for _ in range(count)])
        for position, finding_id in enumerate(ids[:ranked], start=1):
            store.update_finding(conn, finding_id, rank=position, impact_level="critical", severity={"root_bug": "b"})
        batches = planned if planned is not None else (count - ranked + RANKING_BATCH_SIZE - 1) // RANKING_BATCH_SIZE
        store.insert_jobs(
            conn,
            1,
            "ranking",
            [
                {"target_key": PLAN_KEY, "kind": "plan", "status": "completed", "output_json": {"planned": batches}},
                # Jobs as the earlier, sequential planner wrote them: no reserved findings.
                *[
                    {"target_key": f"batch-{index:04d}", "kind": "model", "target": {"batch": index}}
                    for index in range(1, batches + 1)
                ],
                # The batch that ranked the first findings, if any.
                *([{"target_key": "batch-0000", "kind": "model", "status": "completed"}] if ranked else []),
            ],
        )
    return store, ids


def ranking_jobs(store, status=None):
    return [
        job
        for job in store.jobs
        if job["stage"] == "ranking" and job["kind"] == "model" and (status is None or job["status"] == status)
    ]


def run_ranking(processor, store, harness, *, limit=400):
    for _ in range(limit):
        if store.assessments[1]["stage"] != "ranking" or store.assessments[1]["status"] != "running":
            return
        processor.process_once({"id": 1}, lambda selection: harness)
    raise AssertionError("the ranking stage did not finish")


def assert_ranked_once(store, *, unranked=()):
    candidates = ranking_candidates(store.findings)
    ranked = [row for row in candidates if row["rank"] is not None]
    assert sorted(row["id"] for row in candidates if row["rank"] is None) == sorted(unranked)
    assert sorted(row["rank"] for row in ranked) == list(range(1, len(ranked) + 1))
    in_order = sorted(ranked, key=lambda row: row["rank"])
    levels = [LEVEL_ORDER[row["impact_level"]] for row in in_order]
    assert levels == sorted(levels), "a lower level outranks a higher one"
    return in_order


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


@pytest.fixture
def audit_events(monkeypatch):
    events = []
    monkeypatch.setattr(
        processor_module.JobAuditTrail,
        "record",
        lambda self, event, payload, **_: events.append((event, self.job_id, dict(payload))),
    )
    return events


def nested_harness(processor, store, respond, *, width):
    """A harness whose model call lets ``width - 1`` other ranking jobs start and finish meanwhile."""

    depth = {"now": 0, "max": 0}
    seen = []

    def responder(prompt, schema, call_index):
        seen.append({"targets": target_ids_of(prompt), "anchors": anchor_ids_of(prompt)})
        depth["now"] += 1
        depth["max"] = max(depth["max"], depth["now"])
        if depth["now"] < width:
            processor.process_once({"id": 1}, lambda selection: harness)
        depth["now"] -= 1
        return respond(prompt)

    harness = FakeHarness(responders={"ranking": responder})
    return harness, seen, depth


# -- pure functions -----------------------------------------------------------------------


def finding_row(finding_id, rank=None, level=None):
    return {"id": finding_id, "is_canonical": True, "rank": rank, "impact_level": level}


def target_update(finding_id, rank, level):
    return {"id": finding_id, "rank": rank, "impact_level": level, "severity": {"rank": rank, "level": level}}


def test_merge_places_targets_after_their_snapshot_anchor_and_keeps_other_batches():
    # Snapshot: 1, 2, 3. Meanwhile another batch placed 9 after 1 and 8 after 3.
    current = [
        finding_row(1, 1, "high"),
        finding_row(9, 2, "high"),
        finding_row(2, 3, "high"),
        finding_row(3, 4, "high"),
        finding_row(8, 5, "high"),
        finding_row(20),
        finding_row(21),
        finding_row(22),
    ]
    updates = [
        target_update(22, 1, "high"),  # before every anchor
        {"id": 1, "rank": 2},
        target_update(20, 3, "high"),  # after anchor 1
        {"id": 2, "rank": 4},
        {"id": 3, "rank": 5},
        target_update(21, 6, "high"),  # after anchor 3
    ]

    def merged():
        return merge_batch_into_current(current, updates, snapshot_anchor_ids=[1, 2, 3], sort_by_level=True)

    stored = merged()
    order = {update["id"]: update["rank"] for update in stored}
    final = sorted({**{row["id"]: row["rank"] for row in current if row["rank"]}, **order}.items(), key=lambda p: p[1])
    assert [finding_id for finding_id, _ in final] == [22, 1, 9, 20, 2, 3, 8, 21]
    assert [rank for _, rank in final] == list(range(1, 9))
    assert next(update for update in stored if update["id"] == 20)["severity"]["rank"] == 4
    assert stored == merged()  # deterministic


def test_merge_orders_by_level_and_never_ranks_a_finding_twice():
    current = [finding_row(1, 1, "critical"), finding_row(2, 2, "low"), finding_row(5, 3, "low"), finding_row(6)]
    updates = [
        {"id": 1, "rank": 1},
        {"id": 2, "rank": 2},
        target_update(6, 3, "high"),
        target_update(5, 4, "critical"),  # ranked by another job meanwhile: left alone
    ]
    stored = merge_batch_into_current(current, updates, snapshot_anchor_ids=[1, 2], sort_by_level=True)
    assert {update["id"]: update["rank"] for update in stored} == {6: 2, 2: 3, 5: 4}
    assert [update["id"] for update in stored if "impact_level" in update] == [6]
    # Without level sorting (definitions rankers) the model's placement stands.
    plain = merge_batch_into_current(current, updates, snapshot_anchor_ids=[1, 2], sort_by_level=False)
    assert {update["id"]: update["rank"] for update in plain} == {6: 4}


def test_pool_excludes_reserved_ranked_blocked_and_repeatedly_failed_findings():
    records = [finding_row(index) for index in range(1, 9)] + [finding_row(9, 1, "low")]
    records.append({"id": 10, "is_canonical": True, "rank": None, "validation_verdict": "false_positive"})

    def job(job_id, status, ids, error=None):
        return {"id": job_id, "kind": "model", "status": status, "target": {"finding_ids": ids}, "error": error}

    jobs = [
        job(1, "running", [1]),
        job(2, "pending", [2]),  # deferred or requeued: still holds its targets
        job(3, "failed", [3, 4]),
        job(4, "failed", [4], f"blocked. {CYBER_SAFETY_BLOCK_MARKER}."),
        *[job(10 + index, "failed", [5]) for index in range(RANKING_MAX_TARGET_FAILURES)],
        job(20, "completed", [9]),
        {"id": 30, "kind": "plan", "status": "completed", "target": {}},
    ]
    free, failures, excluded = ranking_pool(records, jobs, blocked_marker=CYBER_SAFETY_BLOCK_MARKER)
    assert [row["id"] for row in free] == [3, 6, 7, 8]
    assert failures[3] == 1 and failures[5] == RANKING_MAX_TARGET_FAILURES
    assert set(excluded) == {4, 5} and "cyber-safety" in excluded[4]
    # The job being claimed does not block its own targets.
    assert 1 in [row["id"] for row in ranking_pool(records, jobs, exclude_job_id=1)[0]]
    # Never-failed findings fill a full batch; a failed finding is retried in a smaller one.
    assert [row["id"] for row in next_free_batch(free, failures)] == [3]
    assert free_batches_needed(free, failures) == 2
    many = [finding_row(index) for index in range(1, 48)]
    assert len(next_free_batch(many, {})) == RANKING_BATCH_SIZE and free_batches_needed(many, {}) == 3
    assert free_batches_needed(many, {index: 1 for index in range(1, 12)}) == 3 + 2  # 11 retried in fives, 36 new


# -- parallel batches ---------------------------------------------------------------------


def test_parallel_jobs_reserve_disjoint_targets_and_every_finding_is_ranked_once(repo, tmp_path):
    store, ids = ranking_store(130, ranked=20)
    processor, _ = make_processor(store, repo, tmp_path)
    harness, seen, depth = nested_harness(processor, store, evidence_responder, width=4)

    run_ranking(processor, store, harness)

    assert depth["max"] == 4
    targets = [finding_id for call in seen for finding_id in call["targets"]]
    assert sorted(targets) == ids[20:], "every unranked finding is the target of exactly one job"
    # Jobs that ran at the same time ranked against the same snapshot of the anchors.
    assert seen[0]["anchors"] == seen[1]["anchors"] == ids[:20]
    assert_ranked_once(store)
    reserved = [finding_id for job in ranking_jobs(store, "completed") for finding_id in job_target_ids(job)]
    assert sorted(reserved) == ids[20:]
    assert not ranking_jobs(store, "failed")
    for job in ranking_jobs(store, "completed"):
        if job["target_key"] == "batch-0000":
            continue
        stored_targets = [update["id"] for update in job["output_json"]["updates"] if "impact_level" in update]
        assert sorted(stored_targets) == sorted(job_target_ids(job))


def test_the_first_batch_of_an_assessment_runs_alone(repo, tmp_path):
    store, ids = ranking_store(60)
    processor, _ = make_processor(store, repo, tmp_path)
    harness, seen, depth = nested_harness(processor, store, evidence_responder, width=3)

    run_ranking(processor, store, harness)

    assert seen[0] == {"targets": ids[:20], "anchors": []}
    # No job started while the first batch ran; the two later ones ran together.
    assert seen[1]["anchors"] and sorted(seen[1]["anchors"]) == ids[:20]
    assert seen[2]["anchors"] == seen[1]["anchors"]
    assert_ranked_once(store)


def test_in_flight_assessment_continues_with_jobs_planned_by_the_sequential_engine(repo, tmp_path):
    # One batch is ranked, the second was running when the engine restarted, the others are pending.
    store, ids = ranking_store(95, planned=4, ranked=20)
    old = datetime.now(timezone.utc) - timedelta(hours=1)
    interrupted = ranking_jobs(store, "pending")[0]
    interrupted.update(status="running", started_at=old, prompt_filled="the prompt of the earlier engine")
    processor, _ = make_processor(store, repo, tmp_path)
    harness, seen, _ = nested_harness(processor, store, evidence_responder, width=3)

    run_ranking(processor, store, harness)

    assert interrupted["status"] == "completed" and len(job_target_ids(interrupted)) == RANKING_BATCH_SIZE
    assert sorted(finding_id for call in seen for finding_id in call["targets"]) == ids[20:]
    in_order = assert_ranked_once(store)
    assert len(in_order) == 95
    assert len(ranking_jobs(store, "completed")) == 5 and not ranking_jobs(store, "failed")


def test_requeued_job_keeps_its_reserved_targets_after_a_restart(repo, tmp_path):
    store, ids = ranking_store(70, ranked=20)
    processor, _ = make_processor(store, repo, tmp_path)
    crashed = {}

    def crash(prompt, schema, call_index):
        crashed["targets"] = target_ids_of(prompt)
        raise KeyboardInterrupt  # the engine dies in the middle of the model call

    with pytest.raises(KeyboardInterrupt):
        processor.process_once({"id": 1}, lambda selection: FakeHarness(responders={"ranking": crash}))
    running = ranking_jobs(store, "running")
    assert len(running) == 1 and job_target_ids(running[0]) == crashed["targets"] == ids[20:40]
    running[0]["started_at"] = datetime.now(timezone.utc) - timedelta(hours=1)

    restarted, _ = make_processor(store, repo, tmp_path)
    restarted.engine_started_at = datetime.now(timezone.utc)
    harness, seen, _ = nested_harness(restarted, store, evidence_responder, width=3)
    run_ranking(restarted, store, harness)

    # The requeued job ranks the findings it held; no other job took or duplicated them.
    assert seen[0]["targets"] == ids[20:40]
    assert sorted(finding_id for call in seen for finding_id in call["targets"]) == ids[20:]
    assert job_target_ids(running[0]) == ids[20:40] and running[0]["status"] == "completed"
    assert_ranked_once(store)


def test_targets_of_a_failed_job_return_to_the_pool_and_are_ranked_by_further_jobs(repo, tmp_path):
    store, ids = ranking_store(60, ranked=20)
    processor, _ = make_processor(store, repo, tmp_path)
    calls = []

    def responder(prompt, schema, call_index):
        targets = target_ids_of(prompt)
        calls.append(targets)
        if len(calls) <= 3:  # every attempt of the first job returns an unusable answer
            return {"_kritt_extractor_helper": True, "rankings": []}
        return evidence_responder(prompt)

    run_ranking(processor, store, FakeHarness(responders={"ranking": responder}))

    failed = ranking_jobs(store, "failed")
    assert len(failed) == 1 and job_target_ids(failed[0]) == ids[20:40]
    assert "missing target id" in failed[0]["error"]
    # The twenty findings were ranked again in batches of five, by jobs added to the plan.
    retried = [targets for targets in calls[3:] if set(targets) <= set(ids[20:40])]
    assert sorted(len(targets) for targets in retried) == [5, 5, 5, 5]
    added = [job for job in ranking_jobs(store) if (job["target"] or {}).get("replacement")]
    assert len(added) == 4 and all(job["status"] == "completed" for job in added)
    assert_ranked_once(store)
    plan = next(job for job in store.jobs if job["stage"] == "ranking" and job["kind"] == "plan")
    assert "unranked_finding_ids" not in plan["output_json"]


def test_a_finding_that_cannot_be_ranked_is_isolated_and_reported_not_lost_silently(repo, tmp_path):
    store, ids = ranking_store(45, ranked=20)
    processor, _ = make_processor(store, repo, tmp_path)
    poison = ids[22]

    def responder(prompt, schema, call_index):
        if poison in target_ids_of(prompt):
            raise HarnessError("refused", code="refusal")
        return evidence_responder(prompt)

    run_ranking(processor, store, FakeHarness(responders={"ranking": responder}))

    assert_ranked_once(store, unranked=[poison])
    failed = ranking_jobs(store, "failed")
    assert [len(job_target_ids(job)) for job in failed] == [20, 5, 1]
    plan = next(job for job in store.jobs if job["stage"] == "ranking" and job["kind"] == "plan")
    assert plan["output_json"]["unranked_finding_ids"] == [poison]
    assert f"failed {RANKING_MAX_TARGET_FAILURES} times" in plan["output_json"]["note"]
    assert store.assessments[1]["stage"] != "ranking"


def test_plan_cut_by_an_unchanged_job_limit_gets_no_replacement_jobs(repo, tmp_path):
    store, ids = ranking_store(60, planned=1)
    plan = next(job for job in store.jobs if job["kind"] == "plan")
    plan["output_json"].update(skipped=2, skipped_reason="job_limit")
    store.assessments[1]["configuration"] = {"job_limit": 1, "stages": {"requirements": False}}
    processor, _ = make_processor(store, repo, tmp_path)

    run_ranking(processor, store, FakeHarness(responders={"ranking": evidence_responder}))

    assert len(ranking_jobs(store)) == 1
    assert_ranked_once(store, unranked=ids[20:])
    assert plan["output_json"]["unranked_finding_ids"] == ids[20:]


def test_definitions_ranker_batches_run_in_parallel_too(repo, tmp_path):
    store, ids = ranking_store(70, ranked=20, scoring="definitions")
    processor, _ = make_processor(store, repo, tmp_path)

    def respond(prompt):
        anchors = len(anchor_ids_of(prompt))
        return {
            "_kritt_extractor_helper": True,
            "rankings": [
                {
                    "id": finding_id,
                    "rank": anchors + index,
                    "impact_level": "critical",
                    "finding_class": "vulnerability",
                    "exploitability": "likely",
                    "attack_vector": "network",
                    "privileges_required": "none",
                    "user_interaction": "none",
                    "confidentiality_impact": "high",
                    "integrity_impact": "low",
                    "availability_impact": "none",
                    "preconditions": [],
                    "reasoning": "reachable injection",
                    "root_bug": "string-built query",
                    "summary": "SQL injection",
                }
                for index, finding_id in enumerate(target_ids_of(prompt), start=1)
            ],
        }

    harness, seen, depth = nested_harness(processor, store, respond, width=3)
    run_ranking(processor, store, harness)

    assert depth["max"] == 3
    assert sorted(finding_id for call in seen for finding_id in call["targets"]) == ids[20:]
    assert_ranked_once(store)


# -- guard retries ------------------------------------------------------------------------


def mismatched(prompt, schema=None, call_index=0):
    # The proposed level differs from the computed band and no level change is justified.
    return evidence_responder(prompt, proposed="informational")


def test_guard_problems_are_retried_by_default(repo, tmp_path):
    store, ids = ranking_store(3)
    processor, _ = make_processor(store, repo, tmp_path)
    harness = FakeHarness(responders={"ranking": mismatched})

    run_ranking(processor, store, harness)

    assert len(harness.calls) == 3
    assert "differs from the computed" in harness.calls[1]["prompt"]
    job = ranking_jobs(store, "completed")[0]
    assert [item["resolution"] for item in job["output_json"]["guard_resolutions"]] == ["engine_after_retries"] * 3
    for row in assert_ranked_once(store):
        assert row["impact_level"] == band(vector_for(row["id"]))  # the computed band stands
        assert "guard_resolved_without_retry" not in row["severity"]["review"]


def test_guard_retries_setting_lets_the_engine_decide_on_the_first_answer(repo, tmp_path, monkeypatch, audit_events):
    monkeypatch.setenv("ENGINE_ASSESSMENT_RANKING_GUARD_RETRIES", "0")
    store, ids = ranking_store(3)
    processor, _ = make_processor(store, repo, tmp_path)
    harness = FakeHarness(responders={"ranking": mismatched})

    run_ranking(processor, store, harness)

    assert len(harness.calls) == 1
    job = ranking_jobs(store, "completed")[0]
    resolutions = job["output_json"]["guard_resolutions"]
    assert sorted(item["id"] for item in resolutions) == ids
    for item in resolutions:
        assert item["resolution"] == "engine_without_retry"
        assert item["level"] == item["computed_level"] == band(vector_for(item["id"]))
        assert item["proposed_level"] == "informational"
        assert "differs from the computed" in item["problems"][0]
        assert "guard_resolved_without_retry" in item["review"]
    for row in assert_ranked_once(store):
        severity = row["severity"]
        assert row["impact_level"] == band(vector_for(row["id"]))
        assert severity["guard_resolution"] == "engine_without_retry" and severity["guard_problems"]
        assert "guard_resolved_without_retry" in severity["review"]
        assert any("rejected" in note for note in severity["guard_notes"])
    recorded = [payload for event, _job, payload in audit_events if event == EVENT_RANKING_GUARDS_RESOLVED]
    assert len(recorded) == 1 and sorted(item["id"] for item in recorded[0]["targets"]) == ids


def test_guard_retries_setting_still_retries_coverage_and_schema_errors(repo, tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_ASSESSMENT_RANKING_GUARD_RETRIES", "0")
    store, ids = ranking_store(3)
    processor, _ = make_processor(store, repo, tmp_path)
    answers = []

    def responder(prompt, schema, call_index):
        payload = mismatched(prompt)
        if call_index == 1:
            payload["rankings"] = payload["rankings"][:-1]  # a target is missing
        answers.append(payload)
        return payload

    harness = FakeHarness(responders={"ranking": responder})
    run_ranking(processor, store, harness)

    assert len(harness.calls) == 2
    assert "missing target id" in harness.calls[1]["prompt"]
    assert len(assert_ranked_once(store)) == 3


def test_guard_retries_setting_of_one_allows_one_guard_retry(repo, tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_ASSESSMENT_RANKING_GUARD_RETRIES", "1")
    store, _ = ranking_store(3)
    processor, _ = make_processor(store, repo, tmp_path)
    harness = FakeHarness(responders={"ranking": mismatched})
    run_ranking(processor, store, harness)
    assert len(harness.calls) == 2
    assert len(assert_ranked_once(store)) == 3


def test_unknown_level_of_a_linked_finding_is_flagged(repo, tmp_path):
    # A control finding rated through a chain to a finding another batch has not ranked yet.
    store, ids = ranking_store(
        0,
        records=[record(finding_class="insecure_configuration"), record()],
        planned=2,
    )
    control, linked = ids
    with store.connect() as conn:
        store.update_job(conn, ranking_jobs(store)[1]["id"], target={"batch": 2, "finding_ids": [linked]})
    processor, _ = make_processor(store, repo, tmp_path)

    def responder(prompt, schema, call_index):
        payload = evidence_responder(prompt)
        for item in payload["rankings"]:
            if item["id"] == control:
                item.update(
                    finding_class="insecure_configuration",
                    basis="rubric",
                    cvss_metrics=[],
                    cvss_not_applicable={"category": "insecure_configuration", "reason": "no direct exploit"},
                    rubric_level="high",
                    rubric_justification="enables the linked injection",
                    proposed_level="high",
                    rated_scenario="chain",
                    chain_finding_ids=[linked],
                )
        return payload

    processor.process_once({"id": 1}, lambda selection: FakeHarness(responders={"ranking": responder}))

    row = next(row for row in store.findings if row["id"] == control)
    severity = row["severity"]
    # Without a known level for the link the default cap applies: the level is not raised.
    assert row["impact_level"] == "medium"
    assert "linked_level_unknown_at_ranking" in severity["review"]
    assert any(str(linked) in note and "no level" in note for note in severity["guard_notes"])
    job = ranking_jobs(store, "completed")[0]
    assert job["output_json"]["guard_resolutions"][0]["review"] == severity["review"]


# -- input budget -------------------------------------------------------------------------


def big_record(index, ranked):
    row = record(1400)
    row.update(
        id=1000 + index,
        rank=index if ranked else None,
        impact_level="high" if ranked else None,
        severity={"root_bug": "b" * 400} if ranked else None,
    )
    row["finding"]["title"] = f"Finding {index} " + "t" * 180
    return row


def test_evidence_prompt_is_fitted_without_dropping_a_finding():
    anchors = [big_record(index, True) for index in range(1, 601)]
    targets = [big_record(index, False) for index in range(601, 621)]
    kwargs = {"target_context": "ctx", "ranker_text": "rules", "anchors": anchors, "targets": targets}

    whole = fit_evidence_ranking_prompt(**kwargs, budget=10_000_000)
    assert whole.report is None and len(whole.anchors) == 600 and len(whole.targets) == 20

    fitted = fit_evidence_ranking_prompt(**kwargs, budget=100_000)
    assert prompt_size(fitted.prompt) <= 100_000
    report = fitted.report
    assert report["targets_in_batch"] == len(fitted.targets) >= 1
    assert report["targets_left_for_later_batches"] == 20 - len(fitted.targets) > 0
    assert report["anchors_total"] == 600 and report["anchors_shown"] == len(fitted.anchors) < 600
    assert f"Only {len(fitted.anchors)} of the 600 ranked findings are shown" in fitted.prompt
    assert TRUNCATION_MARKER in fitted.prompt

    # The same targets within a smaller budget: nothing is split off.
    kept = fit_evidence_ranking_prompt(**{**kwargs, "targets": fitted.targets}, budget=60_000, allow_split=False)
    assert kept.targets == fitted.targets and prompt_size(kept.prompt) <= 60_000


def test_ranks_given_against_sampled_anchors_keep_every_anchor_in_place(repo):
    anchors = [big_record(index, True) for index in range(1, 11)]
    targets = [big_record(11, False), big_record(12, False)]
    shown = [anchors[0], anchors[4], anchors[9]]
    payload = {
        "_kritt_extractor_helper": True,
        "rankings": [evidence_item(1011, 2), evidence_item(1012, 5)],  # after anchor 1, after anchor 10
    }
    for row in [*anchors, *targets]:
        row["impact_level"] = row["impact_level"] and "critical"
    payload["rankings"][0]["cvss_metrics"] = payload["rankings"][1]["cvss_metrics"] = [
        {"metric": part.split(":")[0], "value": part.split(":")[1], "justification": "cited"}
        for part in VECTORS["critical"].split("/")
    ]
    payload["rankings"][0]["proposed_level"] = payload["rankings"][1]["proposed_level"] = "critical"
    from open_kritt_engine.assessments.evidence import EvidenceRoot

    updates = check_evidence_ranking_output(
        payload,
        anchors=anchors,
        targets=targets,
        findings=[*anchors, *targets],
        ranker={"id": 6, "content": "rubric"},
        deployment_context_present=False,
        evidence_root=EvidenceRoot(str(repo)),
        final_attempt=False,
        shown_anchors=shown,
    )
    assert [update["id"] for update in updates] == [
        1001,
        1011,
        1002,
        1003,
        1004,
        1005,
        1006,
        1007,
        1008,
        1009,
        1010,
        1012,
    ]
    assert [update["rank"] for update in updates] == list(range(1, 13))
    # A rank outside the shown list is rejected.
    payload["rankings"][1]["rank"] = 6
    with pytest.raises(Exception, match="outside 1..5"):
        check_evidence_ranking_output(
            payload,
            anchors=anchors,
            targets=targets,
            findings=[*anchors, *targets],
            ranker={"id": 6, "content": "rubric"},
            deployment_context_present=False,
            evidence_root=EvidenceRoot(str(repo)),
            final_attempt=False,
            shown_anchors=shown,
        )


def test_definitions_prompt_is_fitted_and_sampled_ranks_are_merged():
    anchors = [big_record(index, True) for index in range(1, 201)]
    targets = [big_record(index, False) for index in range(201, 204)]
    fitted = fit_ranking_prompt(
        target_context="ctx", ranker_text="rules", anchors=anchors, targets=targets, budget=100_000
    )
    assert prompt_size(fitted.prompt) <= 100_000 and fitted.report["anchors_total"] == 200
    assert len(fitted.targets) == 3
    shown = fitted.anchors
    item = {
        "impact_level": "high",
        "finding_class": "vulnerability",
        "exploitability": "likely",
        "attack_vector": "network",
        "privileges_required": "none",
        "user_interaction": "none",
        "confidentiality_impact": "high",
        "integrity_impact": "low",
        "availability_impact": "none",
        "preconditions": [],
        "reasoning": "r",
        "root_bug": "b",
        "summary": "s",
    }
    total = len(shown) + 3
    payload = {
        "_kritt_extractor_helper": True,
        "rankings": [
            {"id": 1201, "rank": 1, **item},
            {"id": 1202, "rank": total - 1, **item},
            {"id": 1203, "rank": total, **item},
        ],
    }
    updates = check_ranking_output(payload, anchors=anchors, targets=targets, shown_anchors=shown)
    assert [update["rank"] for update in updates] == list(range(1, 204))
    order = [update["id"] for update in updates]
    assert order[0] == 1201 and order[-2:] == [1202, 1203]
    assert [finding_id for finding_id in order if finding_id <= 1200] == [row["id"] for row in anchors]


def test_oversized_batch_is_split_and_the_other_targets_are_ranked_by_an_added_job(
    repo, tmp_path, monkeypatch, audit_events
):
    monkeypatch.setenv("ENGINE_POST_PROCESS_MAX_INPUT_CHARS", "100000")
    store, ids = ranking_store(40, text_chars=1400)
    processor, _ = make_processor(store, repo, tmp_path)
    harness = FakeHarness(responders={"ranking": evidence_responder})

    run_ranking(processor, store, harness)

    assert all(prompt_size(call["prompt"]) <= 100_000 for call in harness.calls)
    sizes = [len(target_ids_of(call["prompt"])) for call in harness.calls]
    assert sizes[0] < RANKING_BATCH_SIZE and sum(sizes) == 40
    assert sorted(finding_id for call in harness.calls for finding_id in target_ids_of(call["prompt"])) == ids
    assert_ranked_once(store)
    first = ranking_jobs(store, "completed")[0]
    assert first["output_json"]["input_budget"]["targets_left_for_later_batches"] == RANKING_BATCH_SIZE - sizes[0]
    assert len(job_target_ids(first)) == sizes[0]
    assert len(ranking_jobs(store)) > 2 and not ranking_jobs(store, "failed")
    budget_events = [payload for event, _job, payload in audit_events if event == EVENT_INPUT_BUDGET_APPLIED]
    assert budget_events and budget_events[0]["budget_chars"] < 100_000


def test_prompt_is_refitted_when_the_workspace_context_makes_it_too_long(repo, tmp_path, monkeypatch, audit_events):
    monkeypatch.setenv("ENGINE_POST_PROCESS_MAX_INPUT_CHARS", "100000")
    monkeypatch.setattr(processor_module, "workspace_prompt_context", lambda *_: "w" * 55_000)
    store, ids = ranking_store(4, text_chars=1400)
    processor, _ = make_processor(store, repo, tmp_path)
    harness = FakeHarness(responders={"ranking": evidence_responder})

    run_ranking(processor, store, harness)

    assert len(harness.calls) == 1 and prompt_size(harness.calls[0]["prompt"]) <= 100_000 - 4_096
    assert target_ids_of(harness.calls[0]["prompt"]) == ids
    job = ranking_jobs(store, "completed")[0]
    assert job["output_json"]["input_budget"]["truncated_target_ids"] == ids
    assert job["prompt_filled"] == harness.calls[0]["prompt"]
    assert [event for event, _job, _payload in audit_events][0] == EVENT_INPUT_BUDGET_APPLIED
    assert_ranked_once(store)


def test_prompt_that_cannot_fit_fails_without_calling_the_model(repo, tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_POST_PROCESS_MAX_INPUT_CHARS", "100000")
    monkeypatch.setattr(processor_module, "workspace_prompt_context", lambda *_: "w" * 99_000)
    store, ids = ranking_store(1)
    processor, _ = make_processor(store, repo, tmp_path)
    harness = FakeHarness(responders={"ranking": evidence_responder})

    processor.process_once({"id": 1}, lambda selection: harness)

    assert harness.calls == []
    failed = ranking_jobs(store, "failed")
    assert len(failed) == 1 and "Diagnostic: input_too_large" in failed[0]["error"]
    assert "The model was not called" in failed[0]["error"]
    assert store.assessments[1]["status"] == "running"


def test_evidence_schema_is_unchanged():
    assert "rankings" in evidence_ranking_schema()["properties"]


def test_guard_retries_setting_still_retries_an_answer_without_a_usable_basis(repo, tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_ASSESSMENT_RANKING_GUARD_RETRIES", "0")
    store, ids = ranking_store(2)
    processor, _ = make_processor(store, repo, tmp_path)

    def responder(prompt, schema, call_index):
        payload = evidence_responder(prompt)
        if call_index == 1:
            payload["rankings"][0]["cvss_metrics"] = payload["rankings"][0]["cvss_metrics"][:5]  # no valid vector
        return payload

    harness = FakeHarness(responders={"ranking": responder})
    run_ranking(processor, store, harness)

    assert len(harness.calls) == 2 and "cvss_metrics is missing" in harness.calls[1]["prompt"]
    assert "guard_resolutions" not in ranking_jobs(store, "completed")[0]["output_json"]
    assert len(assert_ranked_once(store)) == 2
