"""End to end on PostgreSQL: a second refresh of an assessment whose first refresh lost its ranks.

Rehearses one production sequence on real tables, with several worker threads sharing one
processor and a stub model:

1. a full run whose validation plan the job limit cut; the limit is raised while the
   assessment ranks, so the plan is extended and names the findings validated late in
   ``rerank_finding_ids``;
2. refresh round 1 on an engine without the fix (``LegacyResetProcessor`` runs the
   ``_reset_stale_ranks`` of that engine): every rank of the original run is dropped and
   only the new findings are ranked, with no anchors;
3. the manual repair: severity and level restored from a backup, ranks renumbered without
   gaps by level, ``rerank_finding_ids`` removed from the validation plan and a marker
   key added. ``ranks_reset_finding_ids`` of round 1 stays on the plan;
4. refresh round 2 on the engine as it is, with new findings, an exact and a near repeat
   of assessed findings and a new false positive.

Round 2 must keep severity, level and relative order of every finding ranked before it,
rank its new findings against the existing ones as anchors, and never apply the reset
list of round 1 again; also when it is paused, fails and is retried, or the job limit is
raised while it runs.

Skipped unless ``OPENKRITT_TEST_DATABASE_URL`` points at a database with the
``database/init`` migrations applied. Every row the tests create is deleted afterwards.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from assessment_fakes import FakeResult, fake_prepare_workspace, stage_of
from test_assessment_parallel_ranking import anchor_ids_of, evidence_responder, target_ids_of
from test_assessment_plan_extension_postgres import (
    HaltingProcessor,
    assessment,
    execute,
    jobs,
    plan,
    raise_limit,
    retry_failed_assessment,
    run_workers,
    set_status,
)
from test_assessment_processor import (
    applicability_responder,
    dedupe_responder,
    requirements_responder,
    validation_payload,
)
from test_assessment_refresh_postgres import (
    Database,
    insert_vulnerabilities,
    request_refresh,
    seed,
    vulnerability_answer,
)
from test_assessment_refresh_postgres import database as database  # noqa: F401 - fixture
from test_assessment_refresh_postgres import repo as repo  # noqa: F401 - fixture
from test_assessment_refresh_postgres import runtime as runtime  # noqa: F401 - fixture

from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.db import PostgresAssessmentStore
from open_kritt_engine.assessments.ranking import LEVEL_ORDER, RANKING_BATCH_SIZE
from open_kritt_engine.runtime_config import ensure_runtime_config_file

DATABASE_URL = os.getenv("OPENKRITT_TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="OPENKRITT_TEST_DATABASE_URL is not set")

assert Database  # imported for the fixtures above

WORKERS = 4
INITIAL = 64
FIRST_VALIDATED = 10
ROUND_1 = 7
ROUND_2 = 23
FALSE_POSITIVES = (5, 17, 40)
MARKER = "ranks_restored_manually_at"


class LegacyResetProcessor(HaltingProcessor):
    """``legacy`` selects the ``_reset_stale_ranks`` of the engine before the fix (build 8e0f131)."""

    halt_after = None
    legacy = False
    # The engine before the fix had no integrity check; ``legacy_with_check`` keeps the check on.
    legacy_with_check = False

    def _check_refresh_integrity(self, conn, assessment, round_number, findings, jobs):
        if not self.legacy or self.legacy_with_check:
            return super()._check_refresh_integrity(conn, assessment, round_number, findings, jobs)
        # The engine before the fix had no integrity check: the round completes with the ranks lost.
        return None

    def _reset_stale_ranks(self, conn, assessment_id, *, refresh_round=None):
        if not self.legacy:
            return super()._reset_stale_ranks(conn, assessment_id, refresh_round=refresh_round)
        row = self._plan_rows(conn, assessment_id).get("validation")
        output = row.get("output_json") if row and isinstance(row.get("output_json"), dict) else {}
        rerank = {int(value) for value in output.get("rerank_finding_ids") or []}
        reset = []
        for record in self.store.load_findings(conn, assessment_id):
            if record.get("rank") is None:
                continue
            finding_id = int(record["id"])
            if finding_id in rerank or record.get("validation_verdict") == "false_positive":
                self.store.update_finding(conn, finding_id, rank=None, impact_level=None, severity=None)
                reset.append(finding_id)
        if reset and row is not None:
            self.store.update_job(conn, int(row["id"]), output_json={**output, "ranks_reset_finding_ids": reset})


def make_processor(db, repo, tmp_path):
    ensure_runtime_config_file(str(tmp_path / "data"))
    config = SimpleNamespace(data_dir=str(tmp_path / "data"), checkout_cache_dir=None, github_token=None)
    return LegacyResetProcessor(
        store=PostgresAssessmentStore(db),
        config=config,
        catalog=load_catalog(),
        prepare_workspace=fake_prepare_workspace(str(repo)),
        engine_started_at=datetime.now(timezone.utc),
        audit_enabled=True,
    )


class Harness:
    """Thread-safe stub for every stage; a finding titled ``FP marker ...`` is a false positive."""

    def __init__(self):
        self.lock = threading.Lock()
        self.calls: list[dict] = []
        self.gate = None

    def run(self, *, prompt, schema, repo_dir, model, thinking_effort, env, runner_image=None, **_):
        stage = stage_of(prompt)
        call = {"stage": stage}
        if stage == "ranking":
            call.update(
                targets=target_ids_of(prompt),
                anchors=anchor_ids_of(prompt) if "Ranked anchors JSON (current" in prompt else [],
            )
        with self.lock:
            self.calls.append(call)
            count = sum(1 for item in self.calls if item["stage"] == stage)
        if self.gate is not None:
            self.gate(stage, count)
        if stage == "validation":
            verdict = "false_positive" if '"title":"FP marker' in prompt else "confirmed"
            return FakeResult(payload=validation_payload(verdict), usage={"input_tokens": 1, "output_tokens": 1})
        responder = {
            "dedupe": dedupe_responder,
            "ranking": lambda prompt, schema, call_index: evidence_responder(prompt),
            "applicability": applicability_responder,
            "requirements": requirements_responder,
        }[stage]
        return FakeResult(payload=responder(prompt, schema, 0), usage={"input_tokens": 1, "output_tokens": 1})

    def of(self, stage, start=0):
        with self.lock:
            return [call for call in self.calls[start:] if call["stage"] == stage]

    def mark(self):
        with self.lock:
            return len(self.calls)


def answer(index, *, false_positive=False):
    item = vulnerability_answer(index)
    if false_positive:
        item["title"] = f"FP marker {index}"
    return item


def completed(row):
    return row["status"] == "completed"


def finding_rows(db, assessment_id):
    """Findings with the JSON columns also as the text PostgreSQL stores (for exact comparison)."""

    with db.connect() as conn:
        return conn.execute(
            """
            SELECT *, severity::text AS severity_text, validation::text AS validation_text
            FROM workflows.assessment_findings WHERE assessment_id = %s ORDER BY id
            """,
            (assessment_id,),
        ).fetchall()


def requirement_rows(db, assessment_id):
    with db.connect() as conn:
        return conn.execute(
            """
            SELECT requirement_id, section_id, status, reason, evidence::text AS evidence, finding_ids, rationale,
                   decided_by, details::text AS details
            FROM workflows.assessment_requirements WHERE assessment_id = %s ORDER BY requirement_id
            """,
            (assessment_id,),
        ).fetchall()


def stored_report(db, assessment_id):
    with db.connect() as conn:
        return conn.execute(
            "SELECT report, report_markdown FROM public.security_assessments WHERE id = %s", (assessment_id,)
        ).fetchone()


def ranked_order(rows):
    ranked = sorted((row for row in rows if row["rank"] is not None), key=lambda row: row["rank"])
    return [row["id"] for row in ranked]


def production_state(db, created, repo, tmp_path, *, remove_rerank=True):
    """Steps 1 to 3 of the module docstring. Returns what round 2 is checked against.

    ``remove_rerank=False`` leaves ``rerank_finding_ids`` on the validation plan: a repair
    that only restored the ranks.
    """

    assessment_id, scan_id = seed(db, created)
    sections = len(load_catalog().sections(1))
    with db.connect() as conn:
        # ``seed`` inserted findings 0..23 of the scan; the rest follow, some of them false positives.
        for index in FALSE_POSITIVES:
            conn.execute(
                """
                UPDATE workflows.vulnerabilities SET json_answer = jsonb_set(json_answer, '{title}', %s::jsonb)
                WHERE scan_id = %s AND json_answer->>'title' = %s
                """,
                (json.dumps(f"FP marker {index}"), scan_id, f"Finding {index}"),
            )
        insert_vulnerabilities(
            conn, scan_id, [answer(index, false_positive=index in FALSE_POSITIVES) for index in range(24, INITIAL)]
        )
    # The limit leaves room for FIRST_VALIDATED validation jobs and for every ranking batch.
    batches = (INITIAL + RANKING_BATCH_SIZE - 1) // RANKING_BATCH_SIZE
    raise_limit(db, assessment_id, FIRST_VALIDATED + batches + 1 + sections)

    processor = make_processor(db, repo, tmp_path)
    processor.legacy = True
    harness = Harness()

    def raise_while_ranking(stage, count):
        # The first batch ranks alone, so it is stored when the second starts: the operator raises the limit.
        if stage == "ranking" and count == 2:
            raise_limit(db, assessment_id, 5000)

    harness.gate = raise_while_ranking
    row = run_workers(processor, db, assessment_id, harness, until=completed, workers=WORKERS)
    assert row["status"] == "completed", row["error"]
    # The first run's report records the status the assessment ended with.
    assert stored_report(db, assessment_id)["report"]["assessment"]["status"] == "completed"
    harness.gate = None
    validation = plan(db, assessment_id, "validation")
    assert validation["extensions"], "the validation plan was not extended"
    late = set(validation["rerank_finding_ids"])
    assert len(late) == INITIAL - FIRST_VALIDATED
    assert validation["ranks_reset_finding_ids"], "no finding was ranked before its late validation"
    backup = {row["id"]: row for row in finding_rows(db, assessment_id)}
    assert len(backup) == INITIAL
    ranked_backup = [finding_id for finding_id, row in backup.items() if row["rank"] is not None]
    assert len(ranked_backup) == INITIAL - len(FALSE_POSITIVES)
    assert len(late & set(ranked_backup)) > RANKING_BATCH_SIZE

    # Round 1 on the engine without the fix: the ranks of the findings validated late are dropped.
    with db.connect() as conn:
        insert_vulnerabilities(conn, scan_id, [answer(index) for index in range(INITIAL, INITIAL + ROUND_1)])
    request_refresh(db, assessment_id)
    mark = harness.mark()
    row = run_workers(processor, db, assessment_id, harness, until=completed, workers=WORKERS)
    assert row["status"] == "completed", row["error"]
    after_round_1 = {row["id"]: row for row in finding_rows(db, assessment_id)}
    lost = [finding_id for finding_id in ranked_backup if after_round_1[finding_id]["rank"] is None]
    assert sorted(lost) == sorted(late & set(ranked_backup)), "the legacy engine did not reproduce the loss"
    validation = plan(db, assessment_id, "validation")
    assert sorted(validation["ranks_reset_finding_ids"]) == sorted(lost)
    round_1_ids = sorted(set(after_round_1) - set(backup))
    assert len(round_1_ids) == ROUND_1 and all(after_round_1[item]["rank"] is not None for item in round_1_ids)
    kept = len(ranked_backup) - len(lost)
    # As in production: the round ranked its findings without the lost findings as anchors.
    assert all(len(call["anchors"]) <= kept + ROUND_1 for call in harness.of("ranking", mark))

    # The manual repair.
    with db.connect() as conn:
        for finding_id in lost:
            conn.execute(
                "UPDATE workflows.assessment_findings SET severity = %s::jsonb, impact_level = %s WHERE id = %s",
                (backup[finding_id]["severity_text"], backup[finding_id]["impact_level"], finding_id),
            )
        rows = conn.execute(
            "SELECT id, impact_level, rank FROM workflows.assessment_findings "
            "WHERE assessment_id = %s AND impact_level IS NOT NULL",
            (assessment_id,),
        ).fetchall()

        def repaired_position(row):
            old = backup.get(row["id"])
            return (LEVEL_ORDER[row["impact_level"]], old is None, old["rank"] if old else row["rank"])

        for position, row in enumerate(sorted(rows, key=repaired_position), start=1):
            conn.execute("UPDATE workflows.assessment_findings SET rank = %s WHERE id = %s", (position, row["id"]))
        conn.execute(
            """
            UPDATE workflows.assessment_jobs
            SET output_json = (CASE WHEN %s THEN output_json - 'rerank_finding_ids' ELSE output_json END)
                || jsonb_build_object(%s::text, now()::text)
            WHERE assessment_id = %s AND stage = 'validation' AND kind = 'plan'
            """,
            (remove_rerank, MARKER, assessment_id),
        )
    # The repair did not touch the ranking plan: it still says round 1 left the lost findings unranked.
    assert sorted(plan(db, assessment_id, "ranking")["unranked_finding_ids"]) == sorted(lost)
    repaired = {row["id"]: row for row in finding_rows(db, assessment_id)}
    ranked = [row for row in repaired.values() if row["rank"] is not None]
    assert len(ranked) == len(ranked_backup) + ROUND_1
    assert sorted(row["rank"] for row in ranked) == list(range(1, len(ranked) + 1))
    for finding_id in ranked_backup:
        assert repaired[finding_id]["severity_text"] == backup[finding_id]["severity_text"]
        assert repaired[finding_id]["impact_level"] == backup[finding_id]["impact_level"]

    processor.legacy = False
    return SimpleNamespace(
        id=assessment_id,
        scan_id=scan_id,
        processor=processor,
        harness=harness,
        before=repaired,
        order_before=ranked_order(repaired.values()),
        plan_before=plan(db, assessment_id, "validation"),
        extensions_before={
            stage: len(plan(db, assessment_id, stage).get("extensions") or [])
            for stage in ("validation", "ranking", "requirements")
        },
        jobs_before={job["id"]: (job["status"], job["target"], job["output_json"]) for job in jobs(db, assessment_id)},
        requirements_before=requirement_rows(db, assessment_id),
    )


def add_round_2(db, state):
    """New findings, a new false positive, an exact repeat and a near repeat of assessed findings."""

    first = INITIAL + ROUND_1
    with db.connect() as conn:
        insert_vulnerabilities(conn, state.scan_id, [answer(index) for index in range(first, first + ROUND_2)])
        insert_vulnerabilities(conn, state.scan_id, [answer(first + ROUND_2, false_positive=True)])
        insert_vulnerabilities(conn, state.scan_id, [answer(0)])
        near = answer(4)
        near.update(title="Near repeat of finding 4", line=23, evidence_locations=["src/module_4.py:23"])
        insert_vulnerabilities(conn, state.scan_id, [near])
    request_refresh(db, state.id)


def assert_round_2(db, state, mark, *, reset=()):
    """What round 2 must leave; ``reset`` are findings ranked before whose rank it may drop."""

    row = assessment(db, state.id)
    assert row["status"] == "completed", row["error"]
    assert [item["state"] for item in row["configuration"]["refreshes"]] == ["completed", "completed"]
    after = {item["id"]: item for item in finding_rows(db, state.id)}
    before = state.before
    reset = set(reset)

    # Nothing decided before the round changed: dedupe, verdict, validation, severity and level.
    for finding_id, old in before.items():
        new = after[finding_id]
        for column in ("is_canonical", "canonical_id", "cluster_id", "dedupe_method", "dedupe_reason"):
            assert new[column] == old[column], (finding_id, column)
        if finding_id in reset:
            assert (new["rank"], new["impact_level"], new["severity"]) == (None, None, None)
            continue
        assert new["validation_verdict"] == old["validation_verdict"], finding_id
        assert new["validation_text"] == old["validation_text"], finding_id
        assert new["severity_text"] == old["severity_text"], finding_id
        assert new["impact_level"] == old["impact_level"], finding_id
        assert (new["rank"] is None) == (old["rank"] is None), finding_id

    # One order without gaps, by level, in which the findings ranked before keep their order.
    ranked = sorted((item for item in after.values() if item["rank"] is not None), key=lambda item: item["rank"])
    assert [item["rank"] for item in ranked] == list(range(1, len(ranked) + 1))
    assert all(item["is_canonical"] and item["validation_verdict"] != "false_positive" for item in ranked)
    assert all(item["impact_level"] and item["severity"] is not None for item in ranked)
    levels = [LEVEL_ORDER[item["impact_level"]] for item in ranked]
    assert levels == sorted(levels)
    order = [item["id"] for item in ranked]
    assert [item for item in order if item in before] == [item for item in state.order_before if item not in reset]

    # The new findings: the repeats joined decided clusters, the false positive is not ranked.
    new = [item for item in after.values() if item["id"] not in before]
    assert len(new) == ROUND_2 + 3
    by_title = {item["finding"]["title"]: item for item in new}
    exact = by_title["Finding 0"]
    assert exact["is_canonical"] is False and exact["dedupe_method"] == "exact" and exact["rank"] is None
    near = by_title["Near repeat of finding 4"]
    assert near["is_canonical"] is False and near["dedupe_method"] == "llm" and near["rank"] is None
    for member in (exact, near):
        canonical = after[member["canonical_id"]]
        assert member["canonical_id"] in before and canonical["is_canonical"] is True
        assert member["id"] in canonical["dedupe_details"]["member_ids"]
    false_positive = next(item for title, item in by_title.items() if title.startswith("FP marker"))
    assert false_positive["validation_verdict"] == "false_positive"
    assert (false_positive["rank"], false_positive["impact_level"], false_positive["severity"]) == (None, None, None)
    rankable = {item["id"] for item in new if item["is_canonical"] and item["validation_verdict"] != "false_positive"}
    assert len(rankable) == ROUND_2
    assert all(after[finding_id]["rank"] is not None for finding_id in rankable)

    # Only the new findings were validated and ranked, and they were ranked against the existing order.
    assert len(state.harness.of("validation", mark)) == ROUND_2 + 1
    calls = state.harness.of("ranking", mark)
    assert {finding_id for call in calls for finding_id in call["targets"]} == rankable
    kept = [item for item in state.order_before if item not in reset]
    assert all(set(kept) <= set(call["anchors"]) for call in calls), "a batch did not see the existing ranks"
    round_2_ranking = [
        job
        for job in jobs(db, state.id, "ranking")
        if job["id"] not in state.jobs_before and job["status"] == "completed"
    ]
    assert round_2_ranking
    assert all(job["output_json"]["anchors_in_snapshot"] >= len(kept) for job in round_2_ranking)

    # The validation plan: the reset list of round 1 and the marker are as they were, never applied again.
    validation = plan(db, state.id, "validation")
    assert validation.get("rerank_finding_ids") == state.plan_before.get("rerank_finding_ids")
    assert validation["ranks_reset_finding_ids"] == state.plan_before["ranks_reset_finding_ids"]
    assert validation[MARKER] == state.plan_before[MARKER]
    entry = next(item for item in validation["refreshes"] if item["round"] == 2)
    assert entry.get("ranks_reset_finding_ids", []) == sorted(reset)

    # The ranking plan no longer says that the findings round 1 left unranked are not ranked.
    ranking = plan(db, state.id, "ranking")
    assert "unranked_finding_ids" not in ranking and "note" not in ranking
    assert "note" not in stored_report(db, state.id)["report"]["stage_notes"].get("ranking", {})

    # No earlier job changed (a retry may run a failed job of the stage again: none failed before).
    now = {job["id"]: (job["status"], job["target"], job["output_json"]) for job in jobs(db, state.id)}
    for job_id, values in state.jobs_before.items():
        assert now[job_id] == values, job_id

    # Requirements: one row per requirement as before; sections the round did not assess are unchanged.
    requirements = requirement_rows(db, state.id)
    assert [item["requirement_id"] for item in requirements] == [
        item["requirement_id"] for item in state.requirements_before
    ]
    requirements_plan = plan(db, state.id, "requirements")
    assessed = set(next(item for item in requirements_plan["refreshes"] if item["round"] == 2)["affected_section_ids"])
    old_requirements = {item["requirement_id"]: item for item in state.requirements_before}
    for item in requirements:
        if item["section_id"] not in assessed:
            old = old_requirements[item["requirement_id"]]
            assert {**item, "finding_ids": None} == {**old, "finding_ids": None}, item["requirement_id"]
            assert set(old["finding_ids"]) <= set(item["finding_ids"])

    # The report lists every canonical finding with the rank and level stored.
    stored = stored_report(db, state.id)
    items = stored["report"]["findings"]["items"]
    canonical = {item["id"]: item for item in after.values() if item["is_canonical"]}
    assert sorted(item["id"] for item in items) == sorted(canonical)
    for item in items:
        assert (item["rank"], item["impact_level"]) == (
            canonical[item["id"]]["rank"],
            canonical[item["id"]]["impact_level"],
        )
    assert [item["id"] for item in items if item["rank"] is not None] == order
    assert [item["round"] for item in stored["report"]["refreshes"]] == [1, 2]
    # The integrity check compared every finding held before the round, and passed.
    integrity = stored["report"]["refreshes"][1]["integrity"]
    assert integrity["checked"] and integrity["passed"] and integrity["violations"] == 0, integrity
    assert integrity["findings_before"] == len(before)
    assert integrity["changed_as_targets"] == len(reset)
    assert row["configuration"]["refreshes"][1]["integrity"]["passed"] is True
    assert stored["report"]["refreshes"][1]["stages"]["ranking"]["ranked"] == ROUND_2
    assert "## Refresh history" in stored["report_markdown"]
    return stored["report"]


@pytest.mark.parametrize("remove_rerank", [True, False], ids=["plan-repaired", "rerank-list-left-on-plan"])
def test_second_refresh_keeps_restored_ranks_and_ranks_new_findings_against_them(
    database,  # noqa: F811
    repo,  # noqa: F811
    tmp_path,
    remove_rerank,
):
    db, created = database
    state = production_state(db, created, repo, tmp_path, remove_rerank=remove_rerank)
    assert ("rerank_finding_ids" in state.plan_before) is not remove_rerank
    add_round_2(db, state)
    mark = state.harness.mark()

    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)

    assert row["status"] == "completed", row["error"]
    report = assert_round_2(db, state, mark)
    # The report is built in the report stage; completing the assessment sets the status it records.
    assert report["assessment"]["status"] == "completed"
    completed_at = datetime.fromisoformat(report["assessment"]["completed_at"])
    assert completed_at.utcoffset() == timedelta(0), "ISO-8601 in UTC"
    assert abs((datetime.now(timezone.utc) - completed_at).total_seconds()) < 600
    assert len(state.harness.of("ranking", mark)) == (ROUND_2 + RANKING_BATCH_SIZE - 1) // RANKING_BATCH_SIZE
    assert len(state.harness.of("applicability", mark)) == 0


def test_second_refresh_paused_failed_retried_and_with_a_raised_limit(database, repo, tmp_path):  # noqa: F811
    """Round 2 is stopped in validation, the job limit is raised, it fails in ranking and is retried."""

    db, created = database
    state = production_state(db, created, repo, tmp_path)
    add_round_2(db, state)
    mark = state.harness.mark()
    start = {stage: len(state.harness.of(stage)) for stage in ("validation", "ranking")}
    fired: set[str] = set()

    def gate(stage, count):
        if stage == "validation" and count == start[stage] + 5 and "pause" not in fired:
            fired.add("pause")
            set_status(db, state.id, "stopped")
        if stage == "ranking" and count == start[stage] + 1 and "fail" not in fired:
            fired.add("fail")
            execute(
                db,
                "UPDATE public.security_assessments SET status = 'failed', error = 'rehearsal' WHERE id = %s",
                (state.id,),
            )

    state.harness.gate = gate
    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)
    assert (row["status"], row["stage"]) == ("stopped", "validation")
    stopped = {item["id"]: item for item in finding_rows(db, state.id)}
    assert all(stopped[item]["rank"] == old["rank"] for item, old in state.before.items())
    # The operator raises the limit while the round is stopped, then resumes it.
    raise_limit(db, state.id, 9000)
    set_status(db, state.id, "pending")
    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)
    assert (row["status"], row["stage"]) == ("failed", "ranking")
    failed = {item["id"]: item for item in finding_rows(db, state.id)}
    assert all(failed[item]["severity_text"] == old["severity_text"] for item, old in state.before.items())
    retry_failed_assessment(db, state.id)
    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)

    assert row["status"] == "completed", row["error"]
    assert fired == {"pause", "fail"}
    assert_round_2(db, state, mark)
    # No plan of the original run was extended for the raised limit, and nothing went back a stage.
    for stage, count in state.extensions_before.items():
        assert len(plan(db, state.id, stage).get("extensions") or []) == count, stage


def test_second_refresh_drops_only_the_rank_of_a_finding_that_became_a_false_positive(database, repo, tmp_path):  # noqa: F811
    db, created = database
    state = production_state(db, created, repo, tmp_path)
    changed = state.order_before[3]
    execute(
        db,
        "UPDATE workflows.assessment_findings SET validation_verdict = 'false_positive' WHERE id = %s",
        (changed,),
    )
    state.before = {item["id"]: item for item in finding_rows(db, state.id)}
    add_round_2(db, state)
    mark = state.harness.mark()

    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)

    assert row["status"] == "completed", row["error"]
    assert_round_2(db, state, mark, reset=[changed])


def test_second_refresh_that_loses_ranks_again_fails_and_keeps_the_report(database, repo, tmp_path):  # noqa: F811
    """The loss of round 1 happening again in round 2, now with the integrity check on."""

    db, created = database
    state = production_state(db, created, repo, tmp_path, remove_rerank=False)
    lost_again = sorted(
        set(state.plan_before["rerank_finding_ids"]) & {item for item, old in state.before.items() if old["rank"]}
    )
    assert lost_again
    report_before = stored_report(db, state.id)
    state.processor.legacy = True
    state.processor.legacy_with_check = True
    add_round_2(db, state)

    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)

    assert (row["status"], row["stage"]) == ("failed", "report")
    assert row["error"].startswith("refresh 2 integrity check failed:")
    counts = json.loads(row["error"].split("counts=", 1)[1])
    assert counts["lost_rank"] == counts["lost_severity"] == counts["lost_impact_level"] == len(lost_again)
    assert counts["violations"] == len(lost_again)
    assert stored_report(db, state.id) == report_before
    rounds = row["configuration"]["refreshes"]
    assert [item["state"] for item in rounds] == ["completed", "requested"]
    assert rounds[1]["integrity"]["passed"] is False
    assert rounds[1]["integrity"]["lost_rank"] == len(lost_again)

    # Retried without a repair, the round fails again: the check is not a one-off.
    state.processor.legacy = False
    retry_failed_assessment(db, state.id)
    row = run_workers(state.processor, db, state.id, state.harness, until=completed, workers=WORKERS)
    assert (row["status"], row["stage"]) == ("failed", "report")
    assert stored_report(db, state.id) == report_before
