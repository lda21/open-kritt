"""Input budget for post-processing prompts: no oversized model input, no lost finding."""

import json
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from open_kritt_engine import harnesses
from open_kritt_engine import post_processing as post_processing_module
from open_kritt_engine.input_budget import (
    DEFAULT_MAX_INPUT_CHARS,
    EVENT_INPUT_BUDGET_APPLIED,
    MAX_INPUT_CHARS_ENV,
    MAX_MAX_INPUT_CHARS,
    MIN_MAX_INPUT_CHARS,
    PROMPT_WRAPPER_RESERVE_CHARS,
    TRUNCATION_MARKER,
    InputBudgetExceeded,
    compact_item,
    fit_anchor_target_prompt,
    max_input_chars,
    prompt_size,
    sample_evenly,
    shrink_context_to_fit,
)
from open_kritt_engine.neutral_ranker import (
    build_neutral_ranker_prompt,
    fit_neutral_ranker_prompt,
    neutral_ranker_batch_for_scan,
)
from open_kritt_engine.post_processing import (
    PostProcessExecutionError,
    PostProcessInputTooLarge,
    PostProcessor,
    build_dedupe_prompt,
    build_ranker_prompt,
    fit_dedupe_prompt,
    fit_ranker_prompt,
    rank_updates_from_payload,
    validate_dedupe_payload,
)
from open_kritt_engine.schema import EXTRACTOR_HELPER_FIELD

PROVIDER_LIMIT = 1_048_576
# stderr of the production failure this module prevents.
PRODUCTION_STDERR = (
    "Error: turn/start: turn/start failed: Input exceeds the maximum length of 1048576 characters. "
    '(code -32602), data: {"input_error_code":"input_too_large","max_chars":1048576,"actual_chars":1092348}'
)


def scan(mode="neutral", **extra):
    return {
        "id": 7,
        "workflow_id": 3,
        "status": "post_processing",
        "repo_full": "org/repo",
        "repo_scope": "full",
        "commit_sha": "abc123",
        "configuration": {},
        "model": "test-model",
        "model_provider": "codex",
        "harness": "codex",
        "thinking_effort": "medium",
        "severity_ranker": "Critical means remote compromise.",
        "severity_ranker_mode": mode,
        **extra,
    }


def finding(row_id, *, rank=None, canonical=True, text_chars=900):
    return {
        "id": row_id,
        "dedupe_is_canonical": canonical,
        "dedupe_canonical_id": row_id if canonical else None,
        "bounty_rank": rank,
        "bounty_rank_impact_level": "medium" if rank is not None else None,
        "rank_root_bug": f"root bug {row_id}" if rank is not None else None,
        "json_answer": {
            "summary": f"finding {row_id} summary",
            "vulnerability_type": "sql_injection",
            "file_path": f"src/module_{row_id}.py",
            "line": row_id,
            "trigger_flow": "t" * text_chars,
            "explanation": "e" * text_chars,
        },
    }


def ranked(count, **kwargs):
    return [finding(index, rank=index, **kwargs) for index in range(1, count + 1)]


def unranked(count, start=100_000, **kwargs):
    return [finding(start + index, **kwargs) for index in range(count)]


def neutral_payload(targets, ranks):
    return {
        EXTRACTOR_HELPER_FIELD: True,
        "rankings": [
            {
                "id": row["id"],
                "rank": rank,
                "impact_level": "medium",
                "finding_class": "vulnerability",
                "exploitability": "likely",
                "attack_vector": "network",
                "privileges_required": "none",
                "user_interaction": "none",
                "confidentiality_impact": "low",
                "integrity_impact": "low",
                "availability_impact": "none",
                "preconditions": [],
                "reasoning": "checked",
                "root_bug": "bug",
                "summary": "summary",
            }
            for row, rank in zip(targets, ranks, strict=True)
        ],
    }


# -- primitives ----------------------------------------------------------------


def test_sample_evenly_keeps_order_and_both_ends():
    rows = list(range(1, 101))
    sample = sample_evenly(rows, 10)
    assert len(sample) == 10
    assert sample[0] == 1 and sample[-1] == 100
    assert sample == sorted(sample)
    assert sample_evenly(rows, 0) == []
    assert sample_evenly(rows, 1) == [1]
    assert sample_evenly(rows, 500) == rows


def test_compact_item_marks_every_cut_and_keeps_the_id():
    item = {"id": 12345678, "summary": "s" * 50, "line": 9, "steps": ["x" * 40, "y" * 40], "short": "ok"}
    assert compact_item(item, None) is item
    compact = compact_item(item, 10)
    assert compact["id"] == 12345678 and compact["line"] == 9 and compact["short"] == "ok"
    assert compact["summary"] == "s" * 10 + TRUNCATION_MARKER
    assert isinstance(compact["steps"], str) and compact["steps"].endswith(TRUNCATION_MARKER)


def test_prompt_size_is_never_smaller_than_the_character_count():
    text = "ä€𝄞" * 10
    assert prompt_size(text) >= len(text)
    assert prompt_size("plain") == 5


def test_max_input_chars_default_override_and_clamp(monkeypatch):
    monkeypatch.delenv(MAX_INPUT_CHARS_ENV, raising=False)
    assert max_input_chars() == DEFAULT_MAX_INPUT_CHARS == 900_000
    assert DEFAULT_MAX_INPUT_CHARS < MAX_MAX_INPUT_CHARS < PROVIDER_LIMIT
    monkeypatch.setenv(MAX_INPUT_CHARS_ENV, "500000")
    assert max_input_chars() == 500_000
    # Like the other engine settings, a value outside the allowed range falls back to the
    # default, so a typo can never lift the budget above the provider limit.
    for invalid in (str(MAX_MAX_INPUT_CHARS + 1), "5000000", str(MIN_MAX_INPUT_CHARS - 1), "0", "many"):
        monkeypatch.setenv(MAX_INPUT_CHARS_ENV, invalid)
        assert max_input_chars() == DEFAULT_MAX_INPUT_CHARS


def test_max_input_chars_reads_the_live_runtime_config(monkeypatch, tmp_path):
    monkeypatch.delenv("ENGINE_RUNTIME_CONFIG_PATH", raising=False)
    monkeypatch.delenv(MAX_INPUT_CHARS_ENV, raising=False)
    (tmp_path / "engine-runtime.env").write_text(f"{MAX_INPUT_CHARS_ENV}=250000\n", encoding="utf-8")
    assert max_input_chars(str(tmp_path)) == 250_000


# -- neutral ranker --------------------------------------------------------------


def test_prompt_that_fits_is_byte_identical_and_unreported():
    anchors, targets = ranked(5), unranked(3)
    fitted = fit_neutral_ranker_prompt(scan(), anchors, targets, budget=DEFAULT_MAX_INPUT_CHARS)
    plain = neutral_ranker_batch_for_scan(scan(), anchors, targets)
    assert fitted.report is None
    assert fitted.prompt == plain.prompt
    assert TRUNCATION_MARKER not in fitted.prompt
    budgeted = neutral_ranker_batch_for_scan(scan(), anchors, targets, max_prompt_chars=DEFAULT_MAX_INPUT_CHARS)
    assert budgeted.prompt == plain.prompt and budgeted.shown_anchors is None and budgeted.input_fit is None

    bounty = fit_ranker_prompt(scan("bug_bounty"), anchors, targets, budget=DEFAULT_MAX_INPUT_CHARS)
    assert bounty.report is None
    assert bounty.prompt == build_ranker_prompt(scan("bug_bounty"), anchors, targets)


def test_production_case_many_ranked_anchors_stay_under_the_provider_limit():
    # 55th neutral batch of a large scan: about 1,100 anchors of roughly 1,000 characters.
    anchors, targets = ranked(1100, text_chars=450), unranked(20, text_chars=450)
    unreduced = neutral_ranker_batch_for_scan(scan(), anchors, targets).prompt
    assert len(unreduced) > PROVIDER_LIMIT  # the prompt that failed in production

    batch = neutral_ranker_batch_for_scan(scan(), anchors, targets, max_prompt_chars=DEFAULT_MAX_INPUT_CHARS)

    assert prompt_size(batch.prompt) <= DEFAULT_MAX_INPUT_CHARS
    assert batch.targets == targets  # the batch is not smaller
    assert len(batch.shown_anchors) == len(anchors)  # every anchor still shown, with shorter fields
    assert batch.input_fit["anchor_field_limit_chars"] is not None
    assert batch.input_fit["target_field_limit_chars"] is None
    assert batch.input_fit["truncated_target_ids"] == []
    assert batch.input_fit["unreduced_prompt_chars"] == len(unreduced)
    assert TRUNCATION_MARKER in batch.prompt
    for row in targets:  # targets are sent in full
        assert json.dumps(row["json_answer"]["explanation"]) in batch.prompt


def test_anchors_are_sampled_when_shortening_is_not_enough_and_every_finding_gets_a_rank():
    anchors, targets = ranked(3000, text_chars=300), unranked(20, text_chars=300)
    budget = 200_000
    batch = neutral_ranker_batch_for_scan(scan(), anchors, targets, max_prompt_chars=budget)

    assert prompt_size(batch.prompt) <= budget
    shown = batch.shown_anchors
    assert 0 < len(shown) < len(anchors)
    assert shown[0]["id"] == anchors[0]["id"] and shown[-1]["id"] == anchors[-1]["id"]
    assert batch.targets == targets
    assert batch.input_fit["anchors_total"] == 3000 and batch.input_fit["anchors_shown"] == len(shown)
    assert f"Only {len(shown)} of the 3000 ranked findings are shown as anchors" in batch.prompt
    assert f"unique integers from 1 to {len(shown) + len(targets)}" in batch.prompt

    # The model places the first target directly after the second shown anchor and the others last.
    total_shown = len(shown) + len(targets)
    ranks = [3] + list(range(total_shown - len(targets) + 2, total_shown + 1))
    payload = neutral_payload(targets, ranks)
    assert batch.validate(payload)
    updates = batch.updates(payload, rank_run_id=1, model="m")

    assert len(updates) == len(anchors) + len(targets)  # nothing dropped
    assert sorted(update["bounty_rank"] for update in updates) == list(range(1, len(updates) + 1))
    position = {update["id"]: update["bounty_rank"] for update in updates}
    anchor_positions = [position[row["id"]] for row in anchors]
    assert anchor_positions == sorted(anchor_positions)  # anchors keep their relative order
    assert position[targets[0]["id"]] == position[shown[1]["id"]] + 1
    assert all(position[row["id"]] > position[anchors[-1]["id"]] for row in targets[1:])

    # A rank outside the shown list is still rejected.
    with pytest.raises(post_processing_module.OutputValidationError):
        batch.validate(neutral_payload(targets, [total_shown + 1] + ranks[1:]))


def test_oversized_targets_are_split_into_more_batches_without_cutting_or_losing_any():
    budget = 60_000
    pending = unranked(20, text_chars=3900)  # about 5,500 characters each: 20 do not fit
    seen: list[int] = []
    batches = 0
    while pending:
        batch = neutral_ranker_batch_for_scan(scan(), [], pending, max_prompt_chars=budget)
        assert prompt_size(batch.prompt) <= budget
        assert batch.targets and batch.targets == pending[: len(batch.targets)]
        if batch.input_fit:
            assert batch.input_fit["target_field_limit_chars"] is None
            assert batch.input_fit["targets_left_for_later_batches"] == len(pending) - len(batch.targets)
        assert TRUNCATION_MARKER not in batch.prompt
        seen.extend(row["id"] for row in batch.targets)
        pending = pending[len(batch.targets) :]
        batches += 1
    assert batches > 1
    assert seen == [row["id"] for row in unranked(20)]


def test_single_oversized_finding_is_truncated_with_a_marker_never_dropped():
    huge = finding(42)
    huge["json_answer"].update({name: "x" * 1500 for name in ("title", "summary", "attack_scenario", "preconditions")})
    budget = 12_000  # smaller than this one finding next to the fixed instructions
    assert prompt_size(neutral_ranker_batch_for_scan(scan(), [], [huge]).prompt) > budget

    batch = neutral_ranker_batch_for_scan(scan(), ranked(50), [huge], max_prompt_chars=budget)

    assert prompt_size(batch.prompt) <= budget
    assert batch.targets == [huge]
    assert '"id":42' in batch.prompt
    assert TRUNCATION_MARKER in batch.prompt
    assert f"Text ending in `{TRUNCATION_MARKER}` was shortened by the engine" in batch.prompt
    assert batch.input_fit["truncated_target_ids"] == [42]
    assert batch.input_fit["target_field_limit_chars"] is not None
    # Deterministic: the same input gives the same prompt.
    again = neutral_ranker_batch_for_scan(scan(), ranked(50), [huge], max_prompt_chars=budget)
    assert again.prompt == batch.prompt


def test_claimed_batch_keeps_its_targets_when_refitted():
    anchors, targets = ranked(400), unranked(20, text_chars=3900)
    budget = 150_000
    fitted = fit_neutral_ranker_prompt(scan(), anchors, targets, budget=budget, allow_split=False)
    assert prompt_size(fitted.prompt) <= budget
    assert fitted.targets == targets


def test_fixed_prompt_text_over_the_budget_is_reported_not_sent():
    with pytest.raises(InputBudgetExceeded):
        fit_neutral_ranker_prompt(
            scan(severity_ranker="r" * 50_000), ranked(3), unranked(2), budget=20_000, allow_split=True
        )


def test_build_neutral_prompt_without_budget_arguments_is_unchanged_by_them():
    anchors, targets = ranked(4), unranked(2)
    base = build_neutral_ranker_prompt(target_context="ctx", ranker_text="rules", anchors=anchors, targets=targets)
    same = build_neutral_ranker_prompt(
        target_context="ctx", ranker_text="rules", anchors=anchors, targets=targets, anchors_total=len(anchors)
    )
    assert base == same


# -- bug bounty ranker and dedupe ----------------------------------------------


def test_bounty_ranker_samples_anchors_and_still_updates_every_anchor():
    anchors, targets = ranked(3000, text_chars=300), unranked(50, text_chars=300)
    budget = 200_000
    fitted = fit_ranker_prompt(scan("bug_bounty"), anchors, targets, budget=budget)

    assert prompt_size(fitted.prompt) <= budget
    assert fitted.targets == targets
    assert 0 < len(fitted.anchors) < len(anchors)
    assert f"Only {len(fitted.anchors)} of the 3000 ranked anchors are shown" in fitted.prompt
    after = fitted.anchors[1]
    payload = {
        EXTRACTOR_HELPER_FIELD: True,
        "summary": "s",
        "missing_from_prompt": "",
        "rankings": [
            {
                "id": row["id"],
                "rank": after["bounty_rank"] + 0.5 if index == 0 else 5000 + index,
                "impact_level": "low",
                "minimum_reward": 0,
                "maximum_reward": 1,
                "reasoning": "r",
                "root_bug": "b",
            }
            for index, row in enumerate(targets)
        ],
    }
    updates = rank_updates_from_payload(
        payload, anchors=anchors, targets=targets, rank_run_id=1, model="m", prompt_filled=fitted.prompt
    )
    assert len(updates) == len(anchors) + len(targets)
    position = {update["id"]: update["bounty_rank"] for update in updates}
    assert sorted(position.values()) == list(range(1, len(updates) + 1))
    assert position[targets[0]["id"]] == position[after["id"]] + 1


def test_bounty_ranker_truncates_unbounded_fields_of_a_single_huge_finding():
    huge = finding(42, text_chars=600_000)  # trigger_flow is not limited by the historical prompt
    assert len(build_ranker_prompt(scan("bug_bounty"), [], [huge])) > 600_000
    fitted = fit_ranker_prompt(scan("bug_bounty"), ranked(10), [huge], budget=100_000)
    assert prompt_size(fitted.prompt) <= 100_000
    assert fitted.targets == [huge] and fitted.report["truncated_target_ids"] == [42]
    assert TRUNCATION_MARKER in fitted.prompt


def test_dedupe_prompt_is_split_and_its_anchors_reduced_without_losing_targets():
    anchors = [finding(index, text_chars=3000) for index in range(1, 101)]
    pending = [finding(1000 + index, canonical=None, text_chars=3000) for index in range(50)]
    budget = 150_000
    assert len(build_dedupe_prompt(scan(), anchors, pending)) > budget
    seen: list[int] = []
    while pending:
        fitted = fit_dedupe_prompt(scan(), anchors, pending, canonical_count=len(anchors), budget=budget)
        assert prompt_size(fitted.prompt) <= budget
        assert fitted.targets and fitted.targets == pending[: len(fitted.targets)]
        # The model's answer is validated against exactly the anchors and targets it was shown.
        clusters = [{"ids": [row["id"]], "reason": "singleton"} for row in fitted.targets]
        payload = {EXTRACTOR_HELPER_FIELD: True, "clusters": clusters}
        assert validate_dedupe_payload(payload, anchors=fitted.anchors, targets=fitted.targets)
        seen.extend(row["id"] for row in fitted.targets)
        pending = pending[len(fitted.targets) :]
    assert seen == [1000 + index for index in range(50)]


def test_generic_fit_raises_only_when_nothing_else_can_be_reduced():
    def render(anchors, targets, anchor_limit, target_limit):
        return "x" * 500 + "a" * len(anchors) + "t" * len(targets)

    with pytest.raises(InputBudgetExceeded) as error:
        fit_anchor_target_prompt(render, anchors=[{"id": 1}], targets=[{"id": 2}], budget=100)
    assert error.value.budget == 100 and error.value.size == 501


def test_shrink_context_cuts_long_values_only_when_needed():
    def render(values):
        return f"Explain {values['summary']} in {values['file_path']}"

    context = {"summary": "s" * 300_000, "file_path": "src/app.py"}
    same, prompt, report = shrink_context_to_fit(context, render, budget=400_000)
    assert same is context and report is None and prompt == render(context)

    shrunk, prompt, report = shrink_context_to_fit(context, render, budget=150_000)
    assert prompt_size(prompt) <= 150_000
    assert shrunk["file_path"] == "src/app.py"
    assert shrunk["summary"].endswith(TRUNCATION_MARKER)
    assert report["context_value_limit_chars"] == 100_000


# -- error classification --------------------------------------------------------


def test_input_too_large_is_a_distinct_non_retryable_failure():
    assert harnesses._classify_harness_output(PRODUCTION_STDERR) == "input_too_large"
    assert "input_too_large" in harnesses.NON_RETRYABLE_HARNESS_FAILURES
    error = harnesses._classified_harness_error(PRODUCTION_STDERR, harness="codex", exit_code=1)
    assert error.code == "input_too_large"
    assert error.retryable is False
    assert harnesses.harness_failure_retry_count(error, 2, 0) == 0
    assert "1092348" not in error.public_message


def test_classification_of_other_failures_is_unchanged():
    blocked = "This request was flagged for possible cybersecurity risk."
    assert harnesses._classify_harness_output(blocked) == "cyber_safety_blocked"
    # A policy block wins even if the output also mentions the input limit.
    assert harnesses._classify_harness_output(f"{blocked}\n{PRODUCTION_STDERR}") == "cyber_safety_blocked"
    assert harnesses._classify_harness_output("the process exited") == "harness_failed"
    # The words alone, for example quoted from a finding, do not classify a run.
    assert harnesses._classify_harness_output("see input_too_large handling in limits.py") == "harness_failed"
    blocked_error = harnesses.HarnessError("blocked", code="cyber_safety_blocked")
    assert harnesses.harness_failure_retry_count(blocked_error, 2, 0) == 0


# -- PostProcessor ---------------------------------------------------------------


class RecordingConn:
    def __init__(self, events):
        self.events = events

    def execute(self, _query, params=None):
        if params and len(params) == 7 and isinstance(params[5], str):
            self.events.append((params[5], json.loads(params[6])))

    def commit(self):
        pass


class FakePostDb:
    def __init__(self, vulnerabilities=None, current=None):
        self.updates = []
        self.events = []
        self.claims = []
        self.rank_updates = []
        self.vulnerabilities = vulnerabilities or []
        self.current = current

    @contextmanager
    def connect(self):
        yield RecordingConn(self.events)

    def update_post_process_metadata(self, _conn, metadata_id, **kwargs):
        self.updates.append({"metadata_id": metadata_id, **kwargs})

    def count_running_post_process(self, _conn, _scan_id, _kind):
        return 0

    def load_scan(self, _conn, _scan_id):
        return self.current

    def load_vulnerabilities(self, _conn, _scan_id):
        return self.vulnerabilities

    def next_post_process_batch_index(self, _conn, _scan_id, _kind):
        return 54

    def claim_post_process_metadata(self, _conn, **kwargs):
        self.claims.append(kwargs)
        return 9

    def apply_rank_updates(self, _conn, *, scan_id, updates):
        self.rank_updates.append(updates)


class RecordingHarness:
    def __init__(self, payload=None, error=None):
        self.payload = payload if payload is not None else {"ok": True}
        self.error = error
        self.prompts = []

    def run(self, **kwargs):
        self.prompts.append(kwargs["prompt"])
        if self.error is not None:
            raise self.error
        return SimpleNamespace(payload=self.payload, usage={"total_tokens": 1}, codex_session_id="s", output=None)


@pytest.fixture
def processor_factory(monkeypatch, tmp_path):
    monkeypatch.delenv("ENGINE_RUNTIME_CONFIG_PATH", raising=False)
    root = tmp_path / "post-job"

    def make(database, *, budget=None, layout="Workspace layout.", retry_count=2):
        root.mkdir(exist_ok=True)
        lines = [f"ENGINE_RETRY_COUNT={retry_count}", "ENGINE_CYBER_SAFETY_RETRY_COUNT=0"]
        if budget is not None:
            lines.append(f"{MAX_INPUT_CHARS_ENV}={budget}")
        (tmp_path / "engine-runtime.env").write_text("\n".join(lines) + "\n", encoding="utf-8")
        prepared = SimpleNamespace(
            workspace=SimpleNamespace(root_dir=str(root), env={"HOME": "/tmp/home"}),
            repo_dir="/tmp/post-repo",
            checked_out_commit="def",
            layout=layout,
            manifest_json='{"dependencies":[]}',
            manifest={},
        )
        monkeypatch.setattr(post_processing_module, "prepare_dependency_workspace", lambda **_kwargs: prepared)
        return PostProcessor(SimpleNamespace(data_dir=str(tmp_path), github_token=None), database)

    return make


def test_provider_input_too_large_is_not_retried(processor_factory):
    database = FakePostDb()
    processor = processor_factory(database, retry_count=2)
    error = harnesses._classified_harness_error(PRODUCTION_STDERR, harness="codex", exit_code=1)
    harness = RecordingHarness(error=error)

    with pytest.raises(PostProcessExecutionError, match="input_too_large"):
        processor._run_harness_with_retries(
            metadata_id=9, scan=scan(), harness=harness, prompt="Rank.", schema={}, validator=lambda _p: None
        )

    assert len(harness.prompts) == 1  # three identical attempts in production


def test_oversized_prompt_without_a_refit_fails_before_the_model_is_called(processor_factory):
    database = FakePostDb()
    processor = processor_factory(database, budget=MIN_MAX_INPUT_CHARS)
    harness = RecordingHarness()

    with pytest.raises(PostProcessInputTooLarge, match="input_too_large") as error:
        processor._run_harness_with_retries(
            metadata_id=9,
            scan=scan(),
            harness=harness,
            prompt="p" * (MIN_MAX_INPUT_CHARS + 1),
            schema={},
            validator=lambda _p: None,
            kind="ranker",
        )

    assert harness.prompts == []
    assert error.value.code == "input_too_large"
    assert isinstance(error.value, PostProcessExecutionError)
    finished = [payload for event, payload in database.events if event == "job_finished"]
    assert finished[-1]["status"] == "failed" and finished[-1]["error_type"] == "PostProcessInputTooLarge"
    assert "input_too_large" in finished[-1]["error_message"]


def test_prompt_is_refitted_to_the_exact_budget_once_the_workspace_context_is_known(processor_factory):
    database = FakePostDb()
    budget = MIN_MAX_INPUT_CHARS
    # A workspace context far larger than the estimate used before the job was claimed.
    processor = processor_factory(database, budget=budget, layout="L" * (PROMPT_WRAPPER_RESERVE_CHARS * 2))
    harness = RecordingHarness()
    refits = []

    def refit(body_budget):
        refits.append(body_budget)
        return "b" * (body_budget - 10), {"anchors_shown": 3, "anchors_total": 9}

    processor._run_harness_with_retries(
        metadata_id=9,
        scan=scan(),
        harness=harness,
        prompt="p" * (budget - PROMPT_WRAPPER_RESERVE_CHARS),
        schema={},
        validator=lambda _p: None,
        kind="ranker",
        input_fit={"anchors_shown": 5, "anchors_total": 9},
        refit=refit,
    )

    assert len(refits) == 1 and 0 < refits[0] < budget
    assert len(harness.prompts) == 1 and prompt_size(harness.prompts[0]) <= budget
    applied = [payload for event, payload in database.events if event == EVENT_INPUT_BUDGET_APPLIED]
    assert applied == [{"anchors_shown": 3, "anchors_total": 9}]
    assert database.updates[0]["prompt_filled"] == harness.prompts[0]


def test_validation_retry_feedback_stays_within_the_budget(processor_factory):
    database = FakePostDb()
    budget = MIN_MAX_INPUT_CHARS
    processor = processor_factory(database, budget=budget, retry_count=1)
    harness = RecordingHarness()
    calls = []

    def validator(_payload):
        calls.append(1)
        if len(calls) == 1:
            raise post_processing_module.OutputValidationError("rankings.0.rank: 'x' is not of type 'integer'")

    def refit(body_budget):
        return "b" * body_budget, {"anchors_shown": 0, "anchors_total": 9}

    processor._run_harness_with_retries(
        metadata_id=9,
        scan=scan(),
        harness=harness,
        prompt="p" * budget,
        schema={},
        validator=validator,
        kind="ranker",
        refit=refit,
    )

    assert len(harness.prompts) == 2
    assert "Previous attempt rejected" in harness.prompts[1]
    assert all(prompt_size(prompt) <= budget for prompt in harness.prompts)


def test_post_script_with_an_oversized_finding_field_is_truncated_and_audited(processor_factory):
    database = FakePostDb()
    budget = MIN_MAX_INPUT_CHARS
    processor = processor_factory(database, budget=budget)
    harness = RecordingHarness()

    processor._run_harness_with_retries(
        metadata_id=9,
        scan=scan(),
        harness=harness,
        prompt="",
        schema={},
        validator=lambda _p: None,
        prompt_template="Explain {{summary}} in {{file_path}}.",
        prompt_context={"summary": "s" * (budget * 2), "file_path": "src/app.py"},
        kind="post_script",
    )

    assert len(harness.prompts) == 1
    sent = harness.prompts[0]
    assert prompt_size(sent) <= budget
    assert TRUNCATION_MARKER in sent and "in src/app.py." in sent
    applied = [payload for event, payload in database.events if event == EVENT_INPUT_BUDGET_APPLIED]
    assert len(applied) == 1 and applied[0]["prompt_chars"] <= budget


def test_post_script_that_fits_is_rendered_unchanged(processor_factory):
    database = FakePostDb()
    processor = processor_factory(database)
    harness = RecordingHarness()
    processor._run_harness_with_retries(
        metadata_id=9,
        scan=scan(),
        harness=harness,
        prompt="",
        schema={},
        validator=lambda _p: None,
        prompt_template="Explain {{summary}}.",
        prompt_context={"summary": "the finding"},
        kind="post_script",
    )
    assert "Explain the finding." in harness.prompts[0]
    assert harness.prompts[0].startswith("Workspace context:")
    assert not [event for event, _payload in database.events if event == EVENT_INPUT_BUDGET_APPLIED]


def test_ranker_batch_of_a_large_scan_runs_within_the_budget_end_to_end(processor_factory):
    current = scan()
    anchors, targets = ranked(1100, text_chars=450), unranked(20, text_chars=450)
    database = FakePostDb(vulnerabilities=[*anchors, *targets], current=current)
    processor = processor_factory(database)  # default budget
    harness = RecordingHarness(payload=neutral_payload(targets, list(range(1101, 1121))))

    assert processor._run_next_ranker_batch(current, harness) is True

    assert len(harness.prompts) == 1  # one model call, no failure
    assert prompt_size(harness.prompts[0]) <= DEFAULT_MAX_INPUT_CHARS < PROVIDER_LIMIT
    assert database.claims[0]["target_vulnerability_ids"] == [row["id"] for row in targets]
    updates = database.rank_updates[0]
    assert len(updates) == len(anchors) + len(targets)
    assert sorted(update["bounty_rank"] for update in updates) == list(range(1, 1121))
    applied = [payload for event, payload in database.events if event == EVENT_INPUT_BUDGET_APPLIED]
    assert len(applied) == 1
    assert applied[0]["anchors_total"] == 1100 and applied[0]["targets_in_batch"] == 20
    assert database.updates[-1]["status"] == "completed"


def test_ranker_batch_claims_only_the_targets_it_sends(processor_factory):
    current = scan()
    targets = unranked(20, text_chars=3900)
    database = FakePostDb(vulnerabilities=targets, current=current)
    processor = processor_factory(database, budget=MIN_MAX_INPUT_CHARS)
    captured = {}

    def capture(**kwargs):
        captured.update(kwargs)
        raise post_processing_module.PostProcessRateLimited("stop", retry_after_seconds=1.0)

    processor._run_harness_with_retries = capture
    with pytest.raises(post_processing_module.PostProcessRateLimited):
        processor._run_next_ranker_batch(current, object())

    claimed = database.claims[0]["target_vulnerability_ids"]
    assert 0 < len(claimed) < 20
    assert claimed == [row["id"] for row in targets[: len(claimed)]]  # the rest stays unranked for the next batch
    assert captured["input_fit"]["targets_left_for_later_batches"] == 20 - len(claimed)
    for target_id in claimed:
        assert f'"id":{target_id}' in captured["prompt"]
