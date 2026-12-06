"""Tests for the neutral severity ranker and its post-processing mode selection."""

import json
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from open_kritt_engine.db import Database
from open_kritt_engine.neutral_ranker import (
    ATTACK_VECTORS,
    CIA_IMPACT_LEVELS,
    DEFAULT_NEUTRAL_LEVEL_DEFINITIONS,
    EXPLOITABILITY_LEVELS,
    FINDING_CLASSES,
    IMPACT_LEVELS,
    NEUTRAL_RANKER_BATCH_SIZE,
    NEUTRAL_RANKER_MODE,
    PRIVILEGES_REQUIRED_LEVELS,
    USER_INTERACTION_LEVELS,
    NeutralRankerValidationError,
    RankerConfigurationError,
    build_neutral_ranker_prompt,
    merge_neutral_ranking,
    neutral_rank_updates_from_payload,
    neutral_ranker_batch_for_scan,
    neutral_ranker_schema,
    neutral_ranker_validator,
    ranker_batch_size_for_scan,
    scan_target_context,
    severity_ranker_mode,
    validate_neutral_rank_positions,
    validate_neutral_ranker_payload,
)
from open_kritt_engine.post_processing import (
    BATCH_SIZE,
    PostProcessor,
    PostProcessRateLimited,
    build_ranker_prompt,
    rank_updates_from_payload,
    ranker_schema,
    validate_ranker_payload,
)
from open_kritt_engine.schema import EXTRACTOR_HELPER_FIELD, OutputValidationError

# ---------------------------------------------------------------------------
# Bug bounty regression fixture: the prompt and schema below were produced by
# the unmodified bounty ranker and must stay byte-for-byte identical.
# ---------------------------------------------------------------------------

BOUNTY_SCAN = {
    "id": 7,
    "workflow_id": 3,
    "repo_full": "example-org/example-app",
    "repo_kind": "remote",
    "commit_sha": "0123456789abcdef0123456789abcdef01234567",
    "repo_scope": "full repository",
    "dependencies": ["example-org/example-lib"],
    "configuration": {"max_files": 4000, "include_tests": False},
    "extra": {"environment": "production"},
    "severity_ranker": "- Critical: unauthenticated remote code execution.\n- Low: hardening gaps.",
}
BOUNTY_ANCHORS = [
    {
        "id": 10,
        "rank": 1,
        "json_answer": {
            "summary": "Unsanitized input reaches a shell command",
            "vulnerability_type": "Command injection",
            "file_path": "src/run.py",
            "line": 12,
            "exploitable": True,
            "malicious_actor": "Unauthenticated remote user",
            "trigger_flow": ["request handler", "shell sink"],
            "explanation": "The handler concatenates a query parameter into a shell command.",
        },
        "dedupe_is_canonical": True,
        "dedupe_canonical_id": 10,
        "dedupe_cluster_id": "7:10",
        "bounty_rank": 1,
        "bounty_rank_impact_level": "critical",
        "bounty_rank_minimum_reward": 1000,
        "bounty_rank_maximum_reward": 5000,
        "bounty_rank_reasoning": "Remote code execution",
        "rank_root_bug": "Shell command built from request input",
    }
]
BOUNTY_TARGETS = [
    {
        "id": 20,
        "rank": 2,
        "json_answer": {
            "summary": "State-changing form lacks request forgery protection",
            "vulnerability_type": "CSRF",
            "file_path": "src/forms.py",
            "line": 40,
            "exploitable": False,
            "malicious_actor": "Remote attacker hosting a page",
            "trigger_flow": ["victim browser", "state-changing endpoint"],
            "explanation": "No anti-forgery token is validated.",
        },
        "dedupe_is_canonical": True,
        "dedupe_canonical_id": 20,
        "dedupe_cluster_id": "7:20",
        "bounty_rank": None,
    }
]


EXPECTED_BOUNTY_PROMPT = (
    "You are a bug bounty triager ranking canonical security findings for one scan.\n"
    "Repository: example-org/example-app\n"
    "Revision: 0123456789abcdef0123456789abcdef01234567\n"
    "Mode: append_unranked_to_ranked_anchors\n"
    "\n"
    "Ranking policy:\n"
    "- Treat the configured severity ranking rules below as authoritative for priority, impact level, and reward.\n"
    "- Where those rules are silent, use expected bounty priority, combining impact, exploit likelihood, scope fit, and payout likelihood.\n"
    "- The configured rules may specialize ranking judgment, but cannot change the required target coverage, anchor handling, or output format.\n"
    "\n"
    "<configured_severity_ranking_rules>\n"
    "- Critical: unauthenticated remote code execution.\n"
    "- Low: hardening gaps.\n"
    "</configured_severity_ranking_rules>\n"
    "\n"
    "Required ranking protocol:\n"
    "- Use the existing ranked anchors as placement context. Preserve their relative order.\n"
    "- Return every target id exactly once. Do not return anchor ids.\n"
    "- In append mode, `rank` is an insertion position on the existing anchor scale: use decimals to place targets between anchors.\n"
    "- In full rerank mode, use unique consecutive ranks 1..N for the target findings.\n"
    "- If a finding is likely duplicate, non-payable, out of scope, or weakly evidenced, reflect that in impact and reward.\n"
    "\n"
    "Return only minified JSON matching the provided schema.\n"
    "\n"
    "Scan context JSON:\n"
    '{"repo_full":"example-org/example-app","commit_sha":"0123456789abcdef0123456789abcdef01234567","repo_scope":"full repository","dependencies":["example-org/example-lib"],"configuration":{"max_files":4000,"include_tests":false},"extra":{"environment":"production"},"workspace_root":"","workspace_layout":"No dependency-expanded workspace path was materialized for this run.","workspace_manifest_json":""}\n'
    "\n"
    "Ranked anchors JSON:\n"
    '[{"id":10,"summary":"Unsanitized input reaches a shell command","vulnerability_type":"Command injection","file_path":"src/run.py","line":12,"exploitable":true,"malicious_actor":"Unauthenticated remote user","trigger_flow":["request handler","shell sink"],"explanation":"The handler concatenates a query parameter into a shell command.","dedupe_is_canonical":true,"dedupe_canonical_id":10,"dedupe_cluster_id":"7:10","bounty_rank":1,"impact_level":"critical","minimum_reward":1000,"maximum_reward":5000,"rank_reasoning":"Remote code execution","root_bug":"Shell command built from request input"}]\n'
    "\n"
    "Target findings JSON:\n"
    '[{"id":20,"summary":"State-changing form lacks request forgery protection","vulnerability_type":"CSRF","file_path":"src/forms.py","line":40,"exploitable":false,"malicious_actor":"Remote attacker hosting a page","trigger_flow":["victim browser","state-changing endpoint"],"explanation":"No anti-forgery token is validated.","dedupe_is_canonical":true,"dedupe_canonical_id":20,"dedupe_cluster_id":"7:20"}]'
)


EXPECTED_BOUNTY_SCHEMA_JSON = '{"$schema": "https://json-schema.org/draft/2020-12/schema", "additionalProperties": false, "properties": {"_kritt_extractor_helper": {"const": true, "type": "boolean"}, "missing_from_prompt": {"type": "string"}, "rankings": {"items": {"additionalProperties": false, "properties": {"id": {"type": "integer"}, "impact_level": {"enum": ["critical", "high", "informational", "low", "medium"], "type": "string"}, "maximum_reward": {"type": "integer"}, "minimum_reward": {"type": "integer"}, "rank": {"type": "number"}, "reasoning": {"type": "string"}, "root_bug": {"type": "string"}}, "required": ["id", "rank", "impact_level", "minimum_reward", "maximum_reward", "reasoning", "root_bug"], "type": "object"}, "type": "array"}, "summary": {"type": "string"}}, "required": ["_kritt_extractor_helper", "rankings", "summary", "missing_from_prompt"], "type": "object"}'


def finding(row_id, *, bounty_rank=None, **answer):
    return {
        "id": row_id,
        "scan_id": 7,
        "rank": bounty_rank or row_id,
        "json_answer": {
            "summary": f"finding {row_id}",
            "vulnerability_type": "Generic weakness",
            "file_path": "src/app.py",
            "line": row_id,
            "trigger_flow": ["entry", "sink"],
            "explanation": f"explanation {row_id}",
            **answer,
        },
        "dedupe_is_canonical": True,
        "dedupe_canonical_id": row_id,
        "bounty_rank": bounty_rank,
        "bounty_rank_impact_level": "high" if bounty_rank else None,
        "rank_root_bug": "anchor root" if bounty_rank else None,
    }


def ranking(row_id, rank, **overrides):
    item = {
        "id": row_id,
        "rank": rank,
        "impact_level": "medium",
        "finding_class": "missing_control",
        "exploitability": "likely",
        "attack_vector": "network",
        "privileges_required": "none",
        "user_interaction": "required",
        "confidentiality_impact": "none",
        "integrity_impact": "high",
        "availability_impact": "none",
        "preconditions": ["victim has an authenticated session"],
        "reasoning": "State-changing request accepted without an anti-forgery token.",
        "root_bug": "No request forgery defence on state-changing actions.",
        "summary": "A forged cross-site request can change account settings.",
    }
    item.update(overrides)
    return item


def payload(*items):
    return {EXTRACTOR_HELPER_FIELD: True, "rankings": list(items)}


def neutral_scan(**overrides):
    return {
        **BOUNTY_SCAN,
        "status": "post_processing",
        "model_provider": "codex",
        "thinking_effort": "medium",
        "model": "test-model",
        "harness": "codex",
        "severity_ranker_mode": "neutral",
        "severity_ranker": "- Medium: important missing controls.\n- Low: hardening gaps.",
        **overrides,
    }


# ---------------------------------------------------------------------------
# Bounty mode stays unchanged
# ---------------------------------------------------------------------------


def test_bounty_prompt_text_is_unchanged_for_a_fixed_input():
    assert build_ranker_prompt(BOUNTY_SCAN, BOUNTY_ANCHORS, BOUNTY_TARGETS) == EXPECTED_BOUNTY_PROMPT


def test_bounty_schema_is_unchanged():
    assert json.dumps(ranker_schema(), sort_keys=True) == EXPECTED_BOUNTY_SCHEMA_JSON


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------


def test_neutral_schema_is_strict_and_has_no_reward_fields():
    schema = neutral_ranker_schema()
    item = schema["properties"]["rankings"]["items"]

    assert schema["properties"][EXTRACTOR_HELPER_FIELD] == {"type": "boolean", "const": True}
    assert schema["required"] == [EXTRACTOR_HELPER_FIELD, "rankings"]
    assert schema["additionalProperties"] is False
    assert item["additionalProperties"] is False
    assert set(item["required"]) == set(item["properties"])
    assert list(item["properties"]) == [
        "id",
        "rank",
        "impact_level",
        "finding_class",
        "exploitability",
        "attack_vector",
        "privileges_required",
        "user_interaction",
        "confidentiality_impact",
        "integrity_impact",
        "availability_impact",
        "preconditions",
        "reasoning",
        "root_bug",
        "summary",
    ]
    assert item["properties"]["id"] == {"type": "integer"}
    assert item["properties"]["rank"] == {"type": "integer"}
    assert item["properties"]["preconditions"] == {"type": "array", "items": {"type": "string"}}
    encoded = json.dumps(schema)
    assert "reward" not in encoded
    assert "missing_from_prompt" not in encoded


def test_neutral_schema_enums_match_the_shared_contract():
    properties = neutral_ranker_schema()["properties"]["rankings"]["items"]["properties"]

    assert IMPACT_LEVELS == ("critical", "high", "medium", "low", "informational")
    assert FINDING_CLASSES == ("vulnerability", "missing_control", "insecure_configuration", "vulnerable_component")
    assert properties["impact_level"]["enum"] == list(IMPACT_LEVELS)
    assert properties["finding_class"]["enum"] == list(FINDING_CLASSES)
    assert properties["exploitability"]["enum"] == ["proven", "likely", "possible", "theoretical"]
    assert properties["exploitability"]["enum"] == list(EXPLOITABILITY_LEVELS)
    assert properties["attack_vector"]["enum"] == list(ATTACK_VECTORS) == ["network", "adjacent", "local", "physical"]
    assert properties["privileges_required"]["enum"] == list(PRIVILEGES_REQUIRED_LEVELS) == ["none", "low", "high"]
    assert properties["user_interaction"]["enum"] == list(USER_INTERACTION_LEVELS) == ["none", "required"]
    for key in ("confidentiality_impact", "integrity_impact", "availability_impact"):
        assert properties[key]["enum"] == list(CIA_IMPACT_LEVELS) == ["none", "low", "high"]
    assert NEUTRAL_RANKER_MODE == "neutral"


# ---------------------------------------------------------------------------
# Prompt
# ---------------------------------------------------------------------------


def test_neutral_prompt_frames_an_independent_assessor_without_rewards():
    prompt = build_neutral_ranker_prompt(
        target_context="Repository: example-org/example-app",
        ranker_text="- High: account takeover.",
        anchors=[],
        targets=[finding(3)],
    )

    assert prompt.startswith("You are an independent application-security assessor")
    assert "You are not a bug bounty triager" in prompt
    assert "Do not consider rewards, payouts, program scope" in prompt
    for bounty_term in ("minimum_reward", "maximum_reward", "non-payable", "payout likelihood", "scope fit"):
        assert bounty_term not in prompt
    assert "Repository: example-org/example-app" in prompt


def test_neutral_prompt_states_the_rating_policy():
    prompt = build_neutral_ranker_prompt(target_context="", ranker_text="rules", anchors=[], targets=[finding(3)])

    assert "realistic impact combined with likelihood under the code's actual design" in prompt
    assert "vulnerabilities, missing controls, insecure configurations and vulnerable components" in prompt
    assert "Rate missing controls and insecure configurations by what they concretely enable" in prompt
    assert "given explicit preconditions and assumptions" in prompt
    assert "Do not discard them as hypothetical" in prompt
    assert "do not inflate them" in prompt
    assert "Network-position and deployment preconditions" in prompt
    assert "lower likelihood. They do not by themselves make a finding informational" in prompt
    assert "Rate secrets and cryptographic weaknesses" in prompt
    assert "by what an attacker can actually achieve with them in this codebase" in prompt
    assert "verify the claimed exploit path against the code, because the claim can be wrong" in prompt
    assert "Put likely false positives last: rate them `informational`" in prompt
    assert "When two levels fit, choose the lower one unless the cited code demonstrates the higher impact" in prompt
    assert "affected functionality is not reached is component hygiene" in prompt
    assert "becomes exploitable only together with another flaw is `low`" in prompt
    assert "say in `reasoning` that the finding is a likely false positive" in prompt
    for field in ("finding_class", "exploitability", "attack_vector", "preconditions", "root_bug"):
        assert f"`{field}`" in prompt


def test_neutral_prompt_inserts_operator_rules_as_authoritative_level_definitions():
    rules = "# House levels\n\n- Critical: full data compromise.\n- Low: missing security headers."
    prompt = build_neutral_ranker_prompt(
        target_context="ctx", ranker_text=f"  {rules}  \n", anchors=[], targets=[finding(3)]
    )

    block = f"<configured_severity_ranking_rules>\n{rules}\n</configured_severity_ranking_rules>"
    assert block in prompt
    assert "Treat the configured severity ranking rules below as the authoritative level definitions" in prompt
    assert prompt.index(block) < prompt.index("Required ranking protocol:")
    assert DEFAULT_NEUTRAL_LEVEL_DEFINITIONS not in prompt


def test_neutral_prompt_falls_back_to_generic_level_definitions():
    prompt = build_neutral_ranker_prompt(target_context="ctx", ranker_text="  ", anchors=[], targets=[finding(3)])

    assert DEFAULT_NEUTRAL_LEVEL_DEFINITIONS in prompt
    assert "bounty" not in DEFAULT_NEUTRAL_LEVEL_DEFINITIONS.lower()


def test_neutral_prompt_full_rerank_and_append_modes_mirror_the_anchor_contract():
    full = build_neutral_ranker_prompt(
        target_context="ctx", ranker_text="r", anchors=[], targets=[finding(3), finding(4)]
    )
    assert "Mode: full_rerank" in full
    assert "use unique consecutive integer ranks 1..2" in full
    assert "Ranked anchors JSON (current rank order; anchor_position 1 is the highest priority):\n[]" in full

    anchors = [finding(10, bounty_rank=1), finding(20, bounty_rank=2)]
    append = build_neutral_ranker_prompt(target_context="ctx", ranker_text="r", anchors=anchors, targets=[finding(3)])
    assert "Mode: append_unranked_to_ranked_anchors" in append
    assert "final merged list of the 2 ranked anchor(s) and 1 target(s)" in append
    assert "Target ranks must be unique integers from 1 to 3" in append
    assert "do not return anchor ids" in append
    assert "Return every target id exactly once" in append
    anchor_json = json.loads(append.split("anchor_position 1 is the highest priority):\n", 1)[1].split("\n\n", 1)[0])
    assert [item["id"] for item in anchor_json] == [10, 20]
    assert [item["anchor_position"] for item in anchor_json] == [1, 2]
    assert anchor_json[0]["current_impact_level"] == "high"
    assert anchor_json[0]["current_root_bug"] == "anchor root"
    target_json = json.loads(append.split("Target findings JSON:\n", 1)[1])
    assert target_json == [
        {
            "id": 3,
            "summary": "finding 3",
            "vulnerability_type": "Generic weakness",
            "file_path": "src/app.py",
            "line": 3,
            "trigger_flow": ["entry", "sink"],
            "explanation": "explanation 3",
        }
    ]


def test_neutral_prompt_accepts_structured_findings_and_truncates_long_text():
    structured = {
        "id": 8,
        "title": "Session cookie lacks the Secure attribute",
        "summary": "Cookie can be sent over plain HTTP.",
        "finding_class": "insecure_configuration",
        "cwe": "CWE-614",
        "preconditions": ["attacker on the network path"],
        "assumptions": ["TLS termination is not guaranteed"],
        "explanation": "x" * 9000,
    }
    prompt = build_neutral_ranker_prompt(target_context="ctx", ranker_text="r", anchors=[], targets=[structured])
    target_json = json.loads(prompt.split("Target findings JSON:\n", 1)[1])

    assert target_json[0]["title"] == "Session cookie lacks the Secure attribute"
    assert target_json[0]["finding_class"] == "insecure_configuration"
    assert target_json[0]["preconditions"] == ["attacker on the network path"]
    assert target_json[0]["assumptions"] == ["TLS termination is not guaranteed"]
    assert len(target_json[0]["explanation"]) == 4000
    assert target_json[0]["explanation"].endswith("...")


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def test_validator_accepts_a_complete_batch_and_normalizes_values():
    targets = [finding(3), finding(4)]
    rankings = validate_neutral_ranker_payload(
        payload(ranking(4, 1.0), ranking(3, 2, preconditions=[])), targets=targets
    )

    assert [(item["id"], item["rank"]) for item in rankings] == [(4, 1), (3, 2)]
    assert isinstance(rankings[0]["rank"], int)
    assert rankings[1]["preconditions"] == []
    assert set(rankings[0]) == set(neutral_ranker_schema()["properties"]["rankings"]["items"]["properties"])


@pytest.mark.parametrize(
    ("items", "expected"),
    [
        ((ranking(3, 1), ranking(99, 2)), "unexpected id 99"),
        ((ranking(3, 1), ranking(10, 2)), "unexpected id 10; return only target ids, never anchor ids"),
        ((ranking(3, 1),), "missing target id(s) [4]"),
        ((ranking(3, 1), ranking(3, 2), ranking(4, 3)), "target id 3 appears more than once"),
        ((ranking(3, 1), ranking(4, 1)), "rank 1 for id 4 duplicates the rank of id 3"),
        ((ranking(3, 0), ranking(4, 1)), "rank 0 for id 3 must be 1 or greater"),
        (
            (ranking(3, 1, exploitability="certain"), ranking(4, 2)),
            "rankings.0.exploitability: 'certain' is not one of",
        ),
        ((ranking(3, 1, impact_level="severe"), ranking(4, 2)), "rankings.0.impact_level: 'severe' is not one of"),
        ((ranking(3, 1, finding_class="bug"), ranking(4, 2)), "rankings.0.finding_class: 'bug' is not one of"),
        ((ranking(3, 1, attack_vector="internet"), ranking(4, 2)), "rankings.0.attack_vector"),
        ((ranking(3, 1, user_interaction="optional"), ranking(4, 2)), "rankings.0.user_interaction"),
        ((ranking(3, 1, integrity_impact="medium"), ranking(4, 2)), "rankings.0.integrity_impact"),
        ((ranking(3, 1.5), ranking(4, 2)), "rankings.0.rank: 1.5 is not of type 'integer'"),
        ((ranking(3, 1, reasoning="  "), ranking(4, 2)), "rankings.0.reasoning: must not be empty for id 3"),
        ((ranking(3, 1, minimum_reward=1), ranking(4, 2)), "Additional properties are not allowed"),
        (
            ({key: value for key, value in ranking(3, 1).items() if key != "root_bug"}, ranking(4, 2)),
            "'root_bug' is a required property",
        ),
    ],
)
def test_validator_rejects_bad_batches_with_actionable_errors(items, expected):
    with pytest.raises(NeutralRankerValidationError) as raised:
        validate_neutral_ranker_payload(payload(*items), targets=[finding(3), finding(4)])

    assert isinstance(raised.value, OutputValidationError)
    assert any(expected in error for error in raised.value.errors), raised.value.errors
    assert expected in str(raised.value)


def test_validator_reports_every_problem_at_once_for_retry_feedback():
    with pytest.raises(NeutralRankerValidationError) as raised:
        validate_neutral_ranker_payload(
            payload(ranking(3, 1, exploitability="sure"), ranking(99, 2), ranking(3, 3)),
            targets=[finding(3), finding(4)],
        )

    errors = raised.value.errors
    assert len(errors) == 4
    assert errors[0].startswith("rankings.0.exploitability:")
    assert "unexpected id 99" in errors[1]
    assert "target id 3 appears more than once" in errors[2]
    assert "missing target id(s) [4]" in errors[3]


def test_validator_rejects_non_object_payloads_and_missing_marker():
    with pytest.raises(NeutralRankerValidationError, match="rankings: 'none' is not of type 'array'"):
        validate_neutral_ranker_payload({EXTRACTOR_HELPER_FIELD: True, "rankings": "none"}, targets=[finding(3)])
    with pytest.raises(NeutralRankerValidationError):
        validate_neutral_ranker_payload(["not", "an", "object"], targets=[finding(3)])
    with pytest.raises(NeutralRankerValidationError, match=EXTRACTOR_HELPER_FIELD):
        validate_neutral_ranker_payload({"rankings": [ranking(3, 1)]}, targets=[finding(3)])


def test_rank_positions_must_fit_the_merged_anchor_and_target_list():
    anchors = [finding(10, bounty_rank=1), finding(20, bounty_rank=2)]
    targets = [finding(3), finding(4)]
    validator = neutral_ranker_validator(anchors=anchors, targets=targets)

    assert [item["rank"] for item in validator(payload(ranking(3, 1), ranking(4, 4)))] == [1, 4]
    with pytest.raises(
        NeutralRankerValidationError, match=r"rank 5 for id 4 is outside 1\.\.4 \(2 anchors \+ 2 targets\)"
    ):
        validator(payload(ranking(3, 1), ranking(4, 5)))
    with pytest.raises(NeutralRankerValidationError, match=r"outside 1\.\.1"):
        validate_neutral_rank_positions([{"id": 3, "rank": 2}], anchor_count=0)


# ---------------------------------------------------------------------------
# Merge and database update mapping
# ---------------------------------------------------------------------------


def test_merge_places_targets_at_their_rank_and_keeps_anchor_order():
    anchors = [finding(10, bounty_rank=1), finding(20, bounty_rank=2), finding(30, bounty_rank=3)]
    rankings = [{"id": 4, "rank": 5}, {"id": 3, "rank": 2}]

    merged = merge_neutral_ranking(rankings, anchors=anchors)

    assert [row_id for row_id, _item in merged] == [10, 3, 20, 30, 4]
    assert [item is None for _row_id, item in merged] == [True, False, True, True, False]


def test_neutral_updates_fill_rank_impact_and_response_and_leave_rewards_null():
    anchors = [finding(10, bounty_rank=1), finding(20, bounty_rank=2)]
    targets = [finding(3), finding(4)]
    response_payload = payload(
        ranking(3, 2, impact_level="high", finding_class="vulnerability", exploitability="proven"),
        ranking(4, 4, impact_level="informational", exploitability="theoretical", reasoning="Likely false positive."),
    )

    updates = neutral_rank_updates_from_payload(
        response_payload, anchors=anchors, targets=targets, rank_run_id=99, model="m", prompt_filled="prompt"
    )

    by_id = {update["id"]: update for update in updates}
    assert [update["id"] for update in updates] == [10, 3, 20, 4]
    assert {row_id: update["bounty_rank"] for row_id, update in by_id.items()} == {10: 1, 3: 2, 20: 3, 4: 4}
    assert all(update["bounty_rank_total_issues"] == 4 for update in updates)
    assert all(update["bounty_rank_run_id"] == 99 and update["bounty_rank_model"] == "m" for update in updates)
    assert "bounty_rank_response" not in by_id[10]
    assert "bounty_rank_impact_level" not in by_id[10]

    target = by_id[3]
    assert target["bounty_rank_impact_level"] == "high"
    assert target["bounty_rank_reasoning"] == ranking(3, 2)["reasoning"]
    assert target["rank_root_bug"] == ranking(3, 2)["root_bug"]
    assert target["bounty_rank_minimum_reward"] is None
    assert target["bounty_rank_maximum_reward"] is None
    assert target["bounty_rank_missing_from_prompt"] is None
    assert target["bounty_rank_prompt_filled"] == "prompt"
    response = target["bounty_rank_response"]
    assert response["ranker_mode"] == "neutral"
    assert response["rank"] == 2
    assert response["requested_rank"] == 2
    assert response["finding_class"] == "vulnerability"
    assert response["exploitability"] == "proven"
    assert response["attack_vector"] == "network"
    assert response["preconditions"] == ["victim has an authenticated session"]
    assert response["summary"] == ranking(3, 2)["summary"]
    assert not any("reward" in key for key in response)
    assert by_id[4]["bounty_rank_response"]["impact_level"] == "informational"


def test_neutral_updates_full_rerank_orders_targets_by_rank():
    updates = neutral_rank_updates_from_payload(
        payload(ranking(3, 2), ranking(4, 1)),
        anchors=[],
        targets=[finding(3), finding(4)],
        rank_run_id=1,
        model="m",
        prompt_filled="",
    )

    assert [(update["id"], update["bounty_rank"]) for update in updates] == [(4, 1), (3, 2)]


def test_neutral_updates_refuse_an_invalid_payload():
    with pytest.raises(NeutralRankerValidationError):
        neutral_rank_updates_from_payload(
            payload(ranking(3, 1)),
            anchors=[],
            targets=[finding(3), finding(4)],
            rank_run_id=1,
            model="m",
            prompt_filled="",
        )


class CapturingConn:
    def __init__(self):
        self.calls = []

    def execute(self, sql, params):
        self.calls.append((sql, params))


def test_database_writes_neutral_updates_with_null_rewards_and_the_whole_response():
    updates = neutral_rank_updates_from_payload(
        payload(ranking(3, 1)),
        anchors=[finding(10, bounty_rank=1)],
        targets=[finding(3)],
        rank_run_id=5,
        model="m",
        prompt_filled="",
    )
    conn = CapturingConn()

    assert Database("postgresql://unused").apply_rank_updates(conn, scan_id=7, updates=updates) == 2

    target_sql, target_params = conn.calls[0]
    anchor_sql, anchor_params = conn.calls[1]
    assert "bounty_rank_minimum_reward = coalesce(%(bounty_rank_minimum_reward)s" in target_sql
    assert target_params["id"] == 3
    assert target_params["bounty_rank"] == 1
    assert target_params["bounty_rank_impact_level"] == "medium"
    assert target_params["bounty_rank_minimum_reward"] is None
    assert target_params["bounty_rank_maximum_reward"] is None
    assert target_params["bounty_rank_missing_from_prompt"] is None
    assert target_params["bounty_rank_response"].obj["ranker_mode"] == "neutral"
    assert target_params["bounty_rank_response"].obj["finding_class"] == "missing_control"
    assert anchor_params["id"] == 10
    assert anchor_params["bounty_rank"] == 2
    assert anchor_params["bounty_rank_response"] is None
    assert anchor_params["bounty_rank_total_issues"] == 2


# ---------------------------------------------------------------------------
# Mode selection
# ---------------------------------------------------------------------------


def test_severity_ranker_mode_defaults_to_bug_bounty():
    assert severity_ranker_mode({}) == "bug_bounty"
    assert severity_ranker_mode({"severity_ranker_mode": None}) == "bug_bounty"
    assert severity_ranker_mode({"severity_ranker_mode": ""}) == "bug_bounty"
    assert severity_ranker_mode({"severity_ranker_mode": "bug_bounty"}) == "bug_bounty"
    assert severity_ranker_mode({"severity_ranker_mode": " Neutral "}) == "neutral"


@pytest.mark.parametrize("value", ["triage", "bug-bounty", 1, ["neutral"]])
def test_unknown_severity_ranker_modes_fail_closed(value):
    with pytest.raises(RankerConfigurationError, match="configuration_error: unsupported severity ranker mode"):
        severity_ranker_mode({"severity_ranker_mode": value})


def test_neutral_batch_is_built_only_for_neutral_scans():
    anchors = [finding(10, bounty_rank=1)]
    targets = [finding(3)]

    assert (
        neutral_ranker_batch_for_scan({**neutral_scan(), "severity_ranker_mode": "bug_bounty"}, anchors, targets)
        is None
    )
    assert (
        neutral_ranker_batch_for_scan(
            {k: v for k, v in neutral_scan().items() if k != "severity_ranker_mode"}, anchors, targets
        )
        is None
    )

    batch = neutral_ranker_batch_for_scan(neutral_scan(), anchors, targets)
    assert batch is not None
    assert batch.schema == neutral_ranker_schema()
    assert batch.prompt_template == "anchored-neutral-ranker"
    assert batch.prompt == build_neutral_ranker_prompt(
        target_context=scan_target_context(neutral_scan()),
        ranker_text=neutral_scan()["severity_ranker"],
        anchors=anchors,
        targets=targets,
    )
    assert "Repository: example-org/example-app" in batch.prompt
    assert "Revision: 0123456789abcdef0123456789abcdef01234567" in batch.prompt
    assert '"extra":{"environment":"production"}' in batch.prompt
    assert neutral_scan()["severity_ranker"] in batch.prompt


# ---------------------------------------------------------------------------
# Post-processing integration
# ---------------------------------------------------------------------------


class FakeConn:
    def commit(self):
        pass


class FakeRankerDb:
    def __init__(self, scan_row, vulnerabilities):
        self.scan_row = scan_row
        self.vulnerabilities = vulnerabilities
        self.claims = []
        self.metadata_updates = []
        self.rank_updates = []

    @contextmanager
    def connect(self):
        yield FakeConn()

    def count_running_post_process(self, _conn, _scan_id, _kind):
        return 0

    def load_scan(self, _conn, _scan_id):
        return self.scan_row

    def load_vulnerabilities(self, _conn, _scan_id):
        return self.vulnerabilities

    def next_post_process_batch_index(self, _conn, _scan_id, _kind):
        return 0

    def claim_post_process_metadata(self, _conn, **kwargs):
        self.claims.append(kwargs)
        return 9

    def update_post_process_metadata(self, _conn, metadata_id, **kwargs):
        self.metadata_updates.append({"metadata_id": metadata_id, **kwargs})

    def apply_rank_updates(self, _conn, *, scan_id, updates):
        self.rank_updates.append({"scan_id": scan_id, "updates": updates})
        return len(updates)


def processor_for(database):
    return PostProcessor(SimpleNamespace(data_dir="/tmp", github_token=None), database)


def test_neutral_scans_run_the_neutral_prompt_schema_validator_and_updates():
    anchors = [finding(10, bounty_rank=1)]
    targets = [finding(3), finding(4)]
    database = FakeRankerDb(neutral_scan(), anchors + targets)
    processor = processor_for(database)
    response_payload = payload(ranking(4, 1, impact_level="high"), ranking(3, 3, impact_level="low"))
    captured = {}

    def fake_harness(**kwargs):
        captured.update(kwargs)
        with pytest.raises(OutputValidationError):
            kwargs["validator"](payload(ranking(4, 1)))
        kwargs["validator"](response_payload)
        return response_payload, {"tokens": 1}, "session", "commit"

    processor._run_harness_with_retries = fake_harness

    assert processor._run_next_ranker_batch(neutral_scan(), object()) is True

    assert captured["kind"] == "ranker"
    assert captured["schema"] == neutral_ranker_schema()
    assert captured["prompt"].startswith("You are an independent application-security assessor")
    assert "bug bounty triager ranking" not in captured["prompt"]
    assert database.claims[0]["kind"] == "ranker"
    assert database.claims[0]["prompt_template"] == "anchored-neutral-ranker"
    updates = {update["id"]: update for update in database.rank_updates[0]["updates"]}
    assert {row_id: update["bounty_rank"] for row_id, update in updates.items()} == {4: 1, 10: 2, 3: 3}
    assert updates[4]["bounty_rank_impact_level"] == "high"
    assert updates[4]["bounty_rank_minimum_reward"] is None
    assert updates[4]["bounty_rank_response"]["ranker_mode"] == "neutral"
    assert database.metadata_updates[-1]["status"] == "completed"
    assert database.metadata_updates[-1]["output_json"] == response_payload


def test_bug_bounty_scans_keep_the_bounty_prompt_schema_and_updates():
    current = {**neutral_scan(), "severity_ranker_mode": "bug_bounty"}
    anchors = [finding(10, bounty_rank=1)]
    targets = [finding(3)]
    database = FakeRankerDb(current, anchors + targets)
    processor = processor_for(database)
    bounty_payload = {
        EXTRACTOR_HELPER_FIELD: True,
        "rankings": [
            {
                "id": 3,
                "rank": 1.5,
                "impact_level": "medium",
                "minimum_reward": 1,
                "maximum_reward": 2,
                "reasoning": "r",
                "root_bug": "b",
            }
        ],
        "summary": "s",
        "missing_from_prompt": "",
    }
    captured = {}

    def fake_harness(**kwargs):
        captured.update(kwargs)
        kwargs["validator"](bounty_payload)
        return bounty_payload, None, None, "commit"

    processor._run_harness_with_retries = fake_harness

    assert processor._run_next_ranker_batch(current, object()) is True

    assert captured["prompt"] == build_ranker_prompt(current, anchors, targets)
    assert captured["schema"] == ranker_schema()
    assert database.claims[0]["prompt_template"] == "anchored-ranker"
    expected = rank_updates_from_payload(
        bounty_payload,
        anchors=anchors,
        targets=targets,
        rank_run_id=9,
        model=database.claims[0]["model"],
        prompt_filled=captured["prompt"],
    )
    actual = database.rank_updates[0]["updates"]
    strip_ts = lambda rows: [{k: v for k, v in row.items() if k != "bounty_rank_ts"} for row in rows]  # noqa: E731
    assert strip_ts(actual) == strip_ts(expected)
    assert validate_ranker_payload(bounty_payload, targets=targets)[0]["minimum_reward"] == 1


def test_unknown_ranker_mode_fails_the_batch_before_any_model_call():
    current = neutral_scan(severity_ranker_mode="payout")
    database = FakeRankerDb(current, [finding(3)])
    processor = processor_for(database)

    def unexpected_harness(**_kwargs):
        raise AssertionError("the harness must not run for an unknown ranker mode")

    processor._run_harness_with_retries = unexpected_harness

    with pytest.raises(RankerConfigurationError, match="configuration_error"):
        processor._run_next_ranker_batch(current, object())
    assert database.claims == []


def test_neutral_prompt_reaches_the_harness_even_when_the_run_is_interrupted():
    database = FakeRankerDb(neutral_scan(), [finding(3)])
    processor = processor_for(database)
    captured = {}

    def capture_prompt(**kwargs):
        captured.update(kwargs)
        raise PostProcessRateLimited("stop after prompt capture", retry_after_seconds=1.0)

    processor._run_harness_with_retries = capture_prompt

    with pytest.raises(PostProcessRateLimited):
        processor._run_next_ranker_batch(neutral_scan(), object())

    assert neutral_scan()["severity_ranker"] in captured["prompt"]
    assert database.metadata_updates[-1]["status"] == "interrupted"
    assert database.rank_updates == []


def test_neutral_batches_are_smaller_than_bug_bounty_batches():
    assert NEUTRAL_RANKER_BATCH_SIZE < BATCH_SIZE
    assert ranker_batch_size_for_scan(neutral_scan(), BATCH_SIZE) == NEUTRAL_RANKER_BATCH_SIZE
    assert ranker_batch_size_for_scan(neutral_scan(), 5) == 5
    bounty = {**neutral_scan(), "severity_ranker_mode": "bug_bounty"}
    assert ranker_batch_size_for_scan(bounty, BATCH_SIZE) == BATCH_SIZE
    assert ranker_batch_size_for_scan({**neutral_scan(), "severity_ranker_mode": None}, BATCH_SIZE) == BATCH_SIZE
    with pytest.raises(RankerConfigurationError):
        ranker_batch_size_for_scan({**neutral_scan(), "severity_ranker_mode": "other"}, BATCH_SIZE)


@pytest.mark.parametrize(
    ("mode", "expected"),
    [("neutral", NEUTRAL_RANKER_BATCH_SIZE), ("bug_bounty", BATCH_SIZE)],
)
def test_ranker_batch_claims_respect_the_mode_batch_size(mode, expected):
    current = {**neutral_scan(), "severity_ranker_mode": mode}
    anchors = [finding(1000, bounty_rank=1)]
    targets = [finding(row_id) for row_id in range(1, BATCH_SIZE + 11)]
    database = FakeRankerDb(current, anchors + targets)
    processor = processor_for(database)

    def fake_harness(**_kwargs):
        raise RuntimeError("stop after the claim")

    processor._run_harness_with_retries = fake_harness

    with pytest.raises(RuntimeError, match="stop after the claim"):
        processor._run_next_ranker_batch(current, object())

    assert database.claims[0]["target_vulnerability_ids"] == list(range(1, expected + 1))
