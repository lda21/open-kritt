"""Verification runs: pure helpers, selection rules and scheduling on the worker threads (no database)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from test_assessment_worker_hook import FakeProcessor, FakeStore, FakeWorker

from open_kritt_engine.assessments import worker_hook
from open_kritt_engine.assessments.processor import ASSESSMENT_WORKSPACE_ID_OFFSET, EVIDENCE_WORKSPACE_ID_OFFSET
from open_kritt_engine.assessments.verification import (
    DEFAULT_IMPACT_LEVELS,
    DEFAULT_VERDICTS,
    MAX_JOBS,
    agreement,
    finding_entry,
    is_major_disagreement,
    level_comparison,
    level_instructions,
    normalize_filter,
    parse_level,
    report_section,
    split_level_fields,
    summarize,
    verification_schema,
)
from open_kritt_engine.assessments.verification_runner import (
    VERIFICATION_EVIDENCE_WORKSPACE_OFFSET,
    VERIFICATION_JOB_WORKSPACE_OFFSET,
    _VerificationModelRunner,
    level_definitions,
    selection_problem,
    selection_record,
)
from open_kritt_engine.assessments.worker_hook import (
    VERIFICATION_WORKERS_SETTING,
    AssessmentScheduler,
)
from open_kritt_engine.models import ModelSelection, with_access_program

# -- agreement ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("original", "second", "expected", "major"),
    [
        ("confirmed", "confirmed", "agree", False),
        ("inconclusive", "inconclusive", "agree", False),
        ("confirmed", "inconclusive", "inconclusive", False),
        ("confirmed", "false_positive", "disagree", True),
        ("false_positive", "needs_runtime", "disagree", True),
        ("needs_human", "confirmed", "disagree", False),
        ("confirmed", None, None, False),
        ("confirmed", "made_up", None, False),
    ],
)
def test_agreement(original, second, expected, major):
    assert agreement(original, second) == expected
    assert is_major_disagreement(original, second) is major


def test_filter_defaults_and_unknown_values():
    assert normalize_filter(None) == {
        "impact_levels": list(DEFAULT_IMPACT_LEVELS),
        "verdicts": list(DEFAULT_VERDICTS),
    }
    assert normalize_filter({"impact_levels": ["high", "high", "bogus", "unrated"], "verdicts": "confirmed"}) == {
        "impact_levels": ["high", "unrated"],
        "verdicts": list(DEFAULT_VERDICTS),
    }
    assert "false_positive" not in DEFAULT_VERDICTS


def row(finding_id, status="completed", original="confirmed", verdict="confirmed", level="critical", run_id=1):
    return {
        "finding_id": finding_id,
        "run_id": run_id,
        "status": status,
        "original_verdict": original,
        "original_impact_level": level,
        "original_cwe": "CWE-89",
        "verdict": verdict if status == "completed" else None,
        "agreement": agreement(original, verdict) if status == "completed" else None,
        "validation": {"verdict": verdict, "verdict_reason": "traced", "cwe": "CWE-79", "summary": "secret text"}
        if status == "completed"
        else None,
    }


def test_summary_counts_by_status_agreement_and_level():
    rows = [
        row(1),
        row(2, verdict="false_positive"),
        row(3, verdict="inconclusive", level="high"),
        row(4, status="refused", level="high"),
        row(5, status="pending", level=None),
    ]
    summary = summarize(rows)
    assert summary["total"] == 5 and summary["open"] == 1
    assert summary["by_status"]["completed"] == 3 and summary["by_status"]["refused"] == 1
    assert summary["by_agreement"] == {"agree": 1, "disagree": 1, "inconclusive": 1}
    assert summary["major_disagreements"] == 1
    assert summary["by_level"]["critical"] == {"total": 2, "agree": 1, "disagree": 1, "inconclusive": 0}
    assert summary["by_level"]["high"]["total"] == 2 and summary["by_level"]["unrated"]["total"] == 1
    assert list(summary["by_level"]) == ["critical", "high", "unrated"]


def test_report_section_lists_finished_results_without_finding_text():
    runs = [{"id": 1, "status": "running", "model": "fake-model", "model_provider": "claude", "filter": {}}]
    section = report_section(runs, [row(1), row(2, status="pending")], generated_at="now")
    assert [item["finding_id"] for item in section["findings"]] == [1]
    assert section["runs"][0]["summary"]["total"] == 2
    assert "secret text" not in repr(section)
    entry = finding_entry(row(7, verdict="needs_human"))
    assert entry["cwe_matches"] is False and entry["agreement"] == "disagree"


# -- model selection: fail closed -----------------------------------------------------------------


def run(**overrides):
    value = {
        "id": 3,
        "model": "fake-model",
        "model_provider": "codex",
        "harness": "codex",
        "thinking_effort": "high",
        "access_program": None,
    }
    value.update(overrides)
    return value


@pytest.mark.parametrize(
    ("overrides", "problem"),
    [
        ({}, None),
        ({"access_program": "daybreak_blue"}, None),
        ({"access_program": "  "}, None),
        ({"access_program": "bogus"}, "unknown access program"),
        ({"model_provider": "claude", "harness": "claude-code", "access_program": "daybreak_blue"}, "applies only"),
        ({"model_provider": "openrouter", "harness": "codex", "access_program": "daybreak_blue"}, "applies only"),
        ({"model": ""}, "no model"),
        ({"model_provider": ""}, "no model_provider"),
    ],
)
def test_selection_problem(overrides, problem):
    found = selection_problem(run(**overrides))
    assert (found is None) if problem is None else (problem in found)


def test_selection_uses_the_run_program_only():
    assessment = {
        "id": 9,
        "model": "primary",
        "model_provider": "codex",
        "harness": "codex",
        "configuration": {"codex_access_program": "daybreak_red", "deployment_context": "x"},
    }
    record = selection_record(assessment, run(access_program="daybreak_blue"))
    selection = with_access_program(
        record, ModelSelection(model="fake-model", model_provider="codex", harness="codex", thinking_effort="high")
    )
    assert selection.access_program == "daybreak_blue"
    record = selection_record(assessment, run())
    selection = with_access_program(
        record, ModelSelection(model="fake-model", model_provider="codex", harness="codex", thinking_effort="high")
    )
    assert selection.access_program is None
    assert record["model"] == "fake-model" and record["id"] == 9


def test_verification_workspaces_do_not_overlap_assessment_workspaces(monkeypatch):
    offsets = sorted(
        [
            ASSESSMENT_WORKSPACE_ID_OFFSET,
            VERIFICATION_JOB_WORKSPACE_OFFSET,
            VERIFICATION_EVIDENCE_WORKSPACE_OFFSET,
            EVIDENCE_WORKSPACE_ID_OFFSET,
        ]
    )
    assert all(later - earlier >= 100_000_000 for earlier, later in zip(offsets, offsets[1:], strict=False))
    assert _VerificationModelRunner.job_workspace_offset == VERIFICATION_JOB_WORKSPACE_OFFSET
    monkeypatch.setenv("ENGINE_CYBER_SAFETY_RETRY_COUNT", "5")
    runner = _VerificationModelRunner(store=None, config=SimpleNamespace(data_dir=""), catalog=object())
    assert runner.cyber_safety_retry_count() == 0


# -- scheduling ----------------------------------------------------------------------------------


class FakeVerifier:
    def __init__(self, results=None, error=None):
        self.results = results
        self.error = error
        self.calls = 0

    def process_once(self, harness_for_selection):
        self.calls += 1
        if self.error:
            raise self.error
        if self.results is None:
            return True
        return self.results.pop(0) if self.results else False


@pytest.fixture(autouse=True)
def default_capacity(monkeypatch):
    monkeypatch.delenv(VERIFICATION_WORKERS_SETTING, raising=False)
    monkeypatch.delenv(worker_hook.ASSESSMENT_WORKERS_SETTING, raising=False)


def scheduler(worker, *, processor=None, verifier=None):
    return AssessmentScheduler(
        worker, store=FakeStore(), processor=processor or FakeProcessor(), verifier=verifier or FakeVerifier()
    )


def test_threads_rotate_scan_assessment_and_verification_work(tmp_path):
    worker = FakeWorker(tmp_path, scan_work=[True] * 10)
    processor, verifier = FakeProcessor(), FakeVerifier()
    hook = scheduler(worker, processor=processor, verifier=verifier)
    kinds = []
    for _ in range(6):
        before = (len(worker.scan_calls), len(processor.calls), verifier.calls)
        assert hook.iteration(0) is True
        after = (len(worker.scan_calls), len(processor.calls), verifier.calls)
        kinds.append("verification" if after[2] > before[2] else "assessment" if after[1] > before[1] else "scan")
    assert kinds == ["scan", "assessment", "verification", "scan", "assessment", "verification"]


def test_verification_runs_when_nothing_else_waits_and_while_an_assessment_runs(tmp_path, monkeypatch):
    monkeypatch.setenv(worker_hook.ASSESSMENT_WORKERS_SETTING, "1")
    verifier = FakeVerifier()
    hook = scheduler(FakeWorker(tmp_path), processor=FakeProcessor(results=[]), verifier=verifier)
    assert hook.iteration(0) is True and verifier.calls == 1
    # Every assessment slot is busy: verification work still runs on its own slots.
    assert hook._acquire()
    assert hook.run_verification_once(1) is True
    assert verifier.calls == 2


def test_verification_slots_are_bounded(tmp_path, monkeypatch):
    monkeypatch.setenv(VERIFICATION_WORKERS_SETTING, "1")
    hook = scheduler(FakeWorker(tmp_path))
    hook._verification_in_use = 1
    assert hook.run_verification_once(0) is False
    hook._verification_in_use = 0
    assert hook.run_verification_once(0) is True


def test_capacity_zero_disables_verification(tmp_path, monkeypatch):
    monkeypatch.setenv(VERIFICATION_WORKERS_SETTING, "0")
    verifier = FakeVerifier()
    hook = scheduler(FakeWorker(tmp_path), processor=FakeProcessor(results=[]), verifier=verifier)
    assert hook.iteration(0) is False
    assert verifier.calls == 0


@pytest.mark.parametrize(("can_pick", "memory_ok"), [(False, True), (True, False)])
def test_admission_checks_gate_verification_work(tmp_path, can_pick, memory_ok):
    verifier = FakeVerifier()
    hook = scheduler(FakeWorker(tmp_path, can_pick=can_pick, memory_ok=memory_ok), verifier=verifier)
    assert hook.run_verification_once(0) is False
    assert verifier.calls == 0
    assert hook._verification_in_use == 0


def test_idle_verification_backs_off(tmp_path, monkeypatch):
    verifier = FakeVerifier(results=[False, True])
    hook = scheduler(FakeWorker(tmp_path), verifier=verifier)
    clock = [100.0]
    monkeypatch.setattr(worker_hook.time, "monotonic", lambda: clock[0])
    assert hook.run_verification_once(0) is False
    assert hook.run_verification_once(0) is False
    assert verifier.calls == 1
    clock[0] += worker_hook.VERIFICATION_IDLE_SECONDS + 0.1
    assert hook.run_verification_once(0) is True


def test_verification_errors_never_stop_other_work(tmp_path):
    worker = FakeWorker(tmp_path, scan_work=[True])
    hook = scheduler(worker, processor=FakeProcessor(results=[]), verifier=FakeVerifier(error=RuntimeError("boom")))
    assert hook.run_verification_once(0) is False
    assert hook._verification_in_use == 0
    assert hook.iteration(0) is True


def test_fake_stores_get_no_default_verifier(tmp_path):
    hook = AssessmentScheduler(FakeWorker(tmp_path), store=FakeStore(), processor=FakeProcessor())
    assert hook.verifier is None and hook.verification_capacity() == 0
    assert hook.run_verification_once(0) is False


# -- the second model's impact level -----------------------------------------------------------


def test_the_verification_schema_extends_the_validation_contract_which_stays_unchanged():
    from open_kritt_engine.assessments.validation import validation_schema

    primary = validation_schema()
    schema = verification_schema()
    assert "assessed_impact_level" not in primary["properties"] and "level_rationale" not in primary["properties"]
    assert schema["properties"]["assessed_impact_level"]["enum"] == [
        "critical",
        "high",
        "medium",
        "low",
        "informational",
        "none",
    ]
    assert set(schema["required"]) == set(primary["required"]) | {"assessed_impact_level", "level_rationale"}
    assert {key: schema["properties"][key] for key in primary["properties"]} == primary["properties"]
    assert schema["additionalProperties"] is False
    assert validation_schema() == primary  # not mutated


def test_level_fields_are_split_from_the_strictly_checked_validation_part():
    rest, level = split_level_fields({"verdict": "confirmed", "assessed_impact_level": "high", "level_rationale": "x"})
    assert rest == {"verdict": "confirmed"}
    assert level == {"assessed_impact_level": "high", "level_rationale": "x"}
    assert split_level_fields(["not", "a", "dict"]) == (["not", "a", "dict"], {})


@pytest.mark.parametrize(
    ("raw", "verdict", "level", "issue"),
    [
        ({"assessed_impact_level": "high", "level_rationale": " Reachable. "}, "confirmed", "high", None),
        ({"assessed_impact_level": "Critical", "level_rationale": ""}, "confirmed", "critical", None),
        ({"assessed_impact_level": "none", "level_rationale": ""}, "false_positive", None, "not rated"),
        ({"assessed_impact_level": "none", "level_rationale": ""}, "confirmed", None, "gave no level"),
        ({"assessed_impact_level": "severe", "level_rationale": "x"}, "confirmed", None, "invalid"),
        ({"assessed_impact_level": 3}, "confirmed", None, "invalid"),
        ({}, "confirmed", None, "returned no"),
    ],
)
def test_a_missing_or_invalid_level_is_none_with_a_reason(raw, verdict, level, issue):
    parsed = parse_level(raw, verdict)
    assert parsed["second_impact_level"] == level
    if issue is None:
        assert parsed["level_issue"] is None
    else:
        assert issue in parsed["level_issue"]
    if raw.get("level_rationale", "").strip():
        assert parsed["level_rationale"] == raw["level_rationale"].strip()


def test_the_level_rationale_is_bounded():
    assert (
        len(
            parse_level({"assessed_impact_level": "low", "level_rationale": "y" * 9000}, "confirmed")["level_rationale"]
        )
        == 2000
    )


@pytest.mark.parametrize(
    ("original", "second", "expected"),
    [
        ("high", "high", ("same", 0)),
        ("medium", "critical", ("higher", 2)),
        ("critical", "informational", ("lower", -4)),
        ("critical", "high", ("lower", -1)),
        (None, "high", ("n/a", None)),
        ("high", None, ("n/a", None)),
        ("unrated", "low", ("n/a", None)),
    ],
)
def test_level_comparison(original, second, expected):
    assert level_comparison(original, second) == expected


def test_the_level_prompt_uses_the_given_definitions_verbatim():
    text = level_instructions("  - Critical: the house definition.\n")
    assert "<level_definitions>\n- Critical: the house definition.\n</level_definitions>" in text
    assert "assessed_impact_level" in text and "level_rationale" in text


def test_level_definitions_come_from_the_ranker_and_fall_back_to_the_ranker_default():
    from open_kritt_engine.neutral_ranker import DEFAULT_NEUTRAL_LEVEL_DEFINITIONS

    assessment = {"id": 4, "configuration": {"severity_ranker_id": 9}}

    class Store:
        def __init__(self, ranker):
            self.ranker = ranker

        def load_severity_ranker(self, conn, ranker_id):
            return self.ranker

        def load_jobs(self, conn, assessment_id, stage):
            return []

    text, info = level_definitions(
        Store({"id": 9, "name": "House", "content": "HOUSE LEVELS", "scoring": "definitions"}), None, assessment
    )
    assert text == "HOUSE LEVELS" and info == {
        "source": "ranker",
        "ranker_id": 9,
        "ranker_name": "House",
        "scoring": "definitions",
    }
    # The configured ranker was deleted: the ranking stage would fail; the level uses the default definitions.
    text, info = level_definitions(Store(None), None, assessment)
    assert (
        text == DEFAULT_NEUTRAL_LEVEL_DEFINITIONS and info["source"].startswith("default") and info["ranker_id"] is None
    )
    text, info = level_definitions(
        Store({"id": 1, "name": "Empty", "content": " "}), None, {"id": 4, "configuration": {}}
    )
    assert text == DEFAULT_NEUTRAL_LEVEL_DEFINITIONS and info["source"] == "default"


def test_the_summary_counts_level_agreement_and_the_level_matrix():
    def row(level, second, agreement_value, status="completed"):
        return {
            "status": status,
            "original_impact_level": level,
            "original_verdict": "confirmed",
            "verdict": "confirmed",
            "agreement": "agree",
            "second_impact_level": second,
            "level_agreement": agreement_value,
        }

    summary = summarize(
        [
            row("critical", "critical", "same"),
            row("critical", "high", "lower"),
            row("high", "critical", "higher"),
            row("high", None, "n/a"),
            row(None, "low", "n/a"),
            row("high", None, None, status="pending"),
        ]
    )
    assert summary["by_level_agreement"] == {"same": 1, "higher": 1, "lower": 1, "n/a": 2}
    assert summary["level_matrix"] == {
        "critical": {"critical": 1, "high": 1},
        "high": {"critical": 1, "none": 1},
        "unrated": {"low": 1},
    }
    section = report_section([], [{**row("medium", "high", "higher"), "run_id": 1, "finding_id": 2, "level_delta": 1}])
    assert section["summary"]["by_level_agreement"]["higher"] == 1
    assert section["findings"][0]["second_impact_level"] == "high"
    assert section["findings"][0]["level_agreement"] == "higher" and section["findings"][0]["level_delta"] == 1


def test_a_run_may_verify_up_to_3000_findings():
    assert MAX_JOBS == 3000


# -- refusal detection (verification jobs) ---------------------------------------------------------


def _stream(*events):
    import json

    return "\n".join(json.dumps(event) for event in events)


def test_refusal_signals_from_claude_outputs():
    from open_kritt_engine.assessments.verification_runner import refusal_signal
    from open_kritt_engine.harnesses import HarnessOutput

    stop = _stream(
        {"type": "system", "subtype": "init"},
        {"type": "result", "subtype": "success", "result": "", "stop_reason": "refusal", "num_turns": 1},
    )
    assert refusal_signal(HarnessOutput(stdout=stop), harness="claude-code") == "stop_reason"
    block = _stream(
        {"type": "assistant", "message": {"id": "m", "content": [{"type": "refusal"}]}},
        {"type": "result", "result": ""},
    )
    assert refusal_signal(HarnessOutput(stdout=block), harness="claude-code") == "content_block"
    assert refusal_signal(HarnessOutput(stdout="I can't help with that."), harness="claude-code") == "text_pattern"
    assert (
        refusal_signal(None, harness="claude-code", message="API Error: ... appears to violate our Usage Policy (x).")
        == "text_pattern"
    )
    final = _stream({"type": "result", "result": "I'm unable to assist with this request.", "stop_reason": "end_turn"})
    assert refusal_signal(HarnessOutput(stdout=final), harness="claude-code") == "text_pattern"


def test_refusal_wording_in_code_the_model_read_or_in_json_is_not_a_refusal():
    from open_kritt_engine.assessments.verification_runner import refusal_signal
    from open_kritt_engine.harnesses import HarnessOutput

    read = _stream(
        {"type": "system", "subtype": "init"},
        {
            "type": "assistant",
            "message": {"id": "m1", "content": [{"type": "tool_use", "id": "t1", "name": "Read", "input": {}}]},
        },
        {
            "type": "user",
            "message": {
                "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "# I can't help with that"}]
            },
        },
        {"type": "result", "result": '{"verdict": "confirmed"}', "stop_reason": "end_turn", "num_turns": 2},
    )
    assert refusal_signal(HarnessOutput(stdout=read), harness="claude-code") is None
    assert (
        refusal_signal(HarnessOutput(stdout='{"verdict":"confirmed","note":"I cannot help"}'), harness="codex") is None
    )
    assert refusal_signal(HarnessOutput(stdout="Segmentation fault"), harness="claude-code") is None
    assert refusal_signal(None, harness="claude-code", message="claude exited with code 1") is None


def test_the_refusal_guard_turns_a_refusal_into_the_cyber_safety_block_and_passes_everything_else():
    from open_kritt_engine.assessments.verification_runner import RefusalGuard
    from open_kritt_engine.harnesses import HarnessError, HarnessOutput

    class Harness:
        name = "claude-code"

        def __init__(self, outcome):
            self.outcome = outcome
            self.calls = 0

        def run(self, **_):
            self.calls += 1
            if isinstance(self.outcome, BaseException):
                raise self.outcome
            return self.outcome

    refusal = HarnessError("no JSON", code="harness_failed", output=HarnessOutput(stdout="I won't help with that."))
    guard = RefusalGuard(Harness(refusal), "claude-code")
    with pytest.raises(HarnessError) as caught:
        guard.run(prompt="p")
    assert caught.value.code == "cyber_safety_blocked" and caught.value.retryable is False
    assert guard.name == "claude-code"

    plain = HarnessError("no JSON", code="harness_failed", output=HarnessOutput(stdout="Segmentation fault"))
    with pytest.raises(HarnessError) as caught:
        RefusalGuard(Harness(plain), "claude-code").run(prompt="p")
    assert caught.value is plain

    ok = SimpleNamespace(payload={"verdict": "confirmed"}, output=HarnessOutput(stdout='{"verdict":"confirmed"}'))
    assert RefusalGuard(Harness(ok), "claude-code").run(prompt="p") is ok


# -- deadlock retries of the verification store ---------------------------------------------------


class _FakeConnection:
    def __init__(self, log):
        self.log = log

    def commit(self):
        self.log.append("commit")


class _FakeDatabase:
    def __init__(self):
        self.log = []

    def connect(self):
        from contextlib import contextmanager

        @contextmanager
        def connection():
            self.log.append("open")
            try:
                yield _FakeConnection(self.log)
            except BaseException:
                self.log.append("rollback")
                raise

        return connection()


def test_the_verification_store_retries_a_deadlocked_transaction_with_a_jittered_pause():
    from psycopg import errors as pg_errors

    from open_kritt_engine.assessments.verification_store import (
        TRANSACTION_RETRIES,
        PostgresVerificationStore,
    )

    database = _FakeDatabase()
    store = PostgresVerificationStore(database)
    pauses = []
    tries = []

    def work(conn):
        tries.append(1)
        if len(tries) < 3:
            raise pg_errors.DeadlockDetected("deadlock detected")
        return "done"

    assert store.transaction(work, sleep=pauses.append) == "done"
    assert len(tries) == 3 and database.log.count("rollback") == 2 and database.log.count("commit") == 1
    assert len(pauses) == 2 and all(0 < pause < 1 for pause in pauses)

    always = []

    def deadlocked(conn):
        always.append(1)
        raise pg_errors.DeadlockDetected("deadlock detected")

    with pytest.raises(pg_errors.DeadlockDetected):
        store.transaction(deadlocked, sleep=lambda _seconds: None)
    assert len(always) == TRANSACTION_RETRIES + 1

    other = []

    def broken(conn):
        other.append(1)
        raise ValueError("not a deadlock")

    with pytest.raises(ValueError):
        store.transaction(broken, sleep=lambda _seconds: None)
    assert other == [1]
