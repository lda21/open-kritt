import io
import json
import subprocess
from contextlib import contextmanager
from pathlib import Path

import pytest

from open_kritt_engine import claude_catalog
from open_kritt_engine.claude_catalog import (
    BASELINE_DEFAULT_MODEL,
    BASELINE_MODELS,
    ClaudeCatalogError,
    ClaudeCodeRunner,
    ClaudeSubscriptionCatalog,
    parse_initialize_models,
    subscription_homes,
    verified_access_models,
)
from open_kritt_engine.model_catalog import ModelCatalogRefresher
from open_kritt_engine.workspace import configured_claude_homes

MYTHOS = "claude-mythos-5-2"
SDK_MODELS = [
    {
        "value": "default",
        "resolvedModel": "claude-example-large",
        "description": "Example Large · Best for everyday",
        "supportsEffort": True,
        "supportedEffortLevels": ["low", "medium", "high", "xhigh", "max"],
    },
    {
        "value": "opus",
        "resolvedModel": "claude-example-large",
        "description": "Example Large · duplicate alias",
        "supportsEffort": True,
        "supportedEffortLevels": ["low", "high"],
    },
    {
        "value": "haiku",
        "resolvedModel": "claude-example-small",
        "description": "Example Small · Fastest",
        "supportsEffort": True,
        "supportedEffortLevels": ["low", "medium", "high", "turbo"],
    },
    {"value": "sonnet", "resolvedModel": "not a model id", "supportedEffortLevels": ["low"]},
    {"value": "custom", "supportsEffort": False},
    "garbage",
]


# --- parsing -----------------------------------------------------------------


def test_parse_initialize_models_pins_full_ids_and_documented_efforts():
    models = parse_initialize_models(SDK_MODELS)
    assert [m["id"] for m in models] == ["claude-example-large", "claude-example-small"]
    assert models[0] == {
        "id": "claude-example-large",
        "label": "Example Large",
        "thinkingEfforts": ["low", "medium", "high", "xhigh", "max"],
    }
    # Unknown effort names reported by the CLI are dropped, never forwarded.
    assert models[1]["thinkingEfforts"] == ["low", "medium", "high"]


def test_parse_initialize_models_rejects_non_lists():
    assert parse_initialize_models(None) == []
    assert parse_initialize_models({"models": []}) == []


def test_verified_access_models_accepts_only_claude_model_ids():
    assert verified_access_models("claude-mythos-5-2, claude-mythos-5-2 ;rm -rf /, gpt-6, claude-x") == [MYTHOS]
    assert verified_access_models("") == []


def test_verified_access_models_reads_environment(monkeypatch):
    monkeypatch.setenv(claude_catalog.VERIFIED_ACCESS_MODELS_ENV, "claude-mythos-5-2")
    assert verified_access_models() == [MYTHOS]


def test_subscription_homes_requires_a_credential_file(tmp_path):
    with_login = tmp_path / "a" / ".claude"
    without_login = tmp_path / "b" / ".claude"
    with_login.mkdir(parents=True)
    without_login.mkdir(parents=True)
    (with_login / ".credentials.json").write_text("{}")
    assert subscription_homes([str(with_login), str(without_login), str(with_login)]) == [str(with_login)]


# --- Claude Code runner ----------------------------------------------------------


def fake_prepare(calls):
    def prepare(source, target, *, harness_timeout_seconds):
        calls.append((str(source), Path(target).name, harness_timeout_seconds))
        (Path(target) / ".credentials.json").write_text('{"claudeAiOauth": {}}')
        return 4_102_444_800_000

    return prepare


class RecordingInput(io.StringIO):
    def close(self):
        self.written = self.getvalue()
        super().close()


class FakeProcess:
    def __init__(self, lines):
        self.stdin = RecordingInput()
        self.stdout = io.StringIO("".join(lines))
        self.terminated = False

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.terminated = True


def runner_with_process(monkeypatch, lines, recorded):
    monkeypatch.setattr(claude_catalog.select, "select", lambda r, w, x, t: (r, [], []))

    def popen(command, **kwargs):
        recorded["command"] = command
        recorded["env"] = kwargs["env"]
        recorded["process"] = FakeProcess(lines)
        return recorded["process"]

    calls = []
    recorded["prepare"] = calls
    return ClaudeCodeRunner(popen=popen, prepare_credentials=fake_prepare(calls))


def control_response(models):
    return (
        json.dumps(
            {
                "type": "control_response",
                "response": {
                    "subtype": "success",
                    "request_id": "open-kritt-models",
                    "response": {"models": models, "account": {}},
                },
            }
        )
        + "\n"
    )


def test_discover_uses_sdk_initialize_on_an_isolated_subscription_snapshot(monkeypatch, tmp_path):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-should-not-leak")
    monkeypatch.setenv("CLAUDE_CODE_USE_BEDROCK", "1")
    recorded = {}
    runner = runner_with_process(
        monkeypatch, ["not json\n", json.dumps({"type": "system"}) + "\n", control_response(SDK_MODELS)], recorded
    )
    models = runner.discover(str(tmp_path / "account" / ".claude"))

    assert [m["id"] for m in models] == ["claude-example-large", "claude-example-small"]
    request = json.loads(recorded["process"].stdin.written)
    assert request["request"] == {"subtype": "initialize"}
    assert recorded["command"][:2] == ["claude", "-p"]
    assert "stream-json" in recorded["command"] and "--strict-mcp-config" in recorded["command"]
    tools = recorded["command"].index("--tools")
    assert recorded["command"][tools + 1] == ""
    env = recorded["env"]
    assert "ANTHROPIC_API_KEY" not in env and "CLAUDE_CODE_USE_BEDROCK" not in env
    assert env["CLAUDE_CONFIG_DIR"].endswith("/.claude")
    assert recorded["prepare"][0][0] == str(tmp_path / "account" / ".claude")
    assert recorded["process"].terminated
    # The snapshot directory is disposable.
    assert not Path(env["CLAUDE_CONFIG_DIR"]).exists()


def test_discover_fails_closed_on_error_or_empty_list(monkeypatch, tmp_path):
    error = json.dumps(
        {"type": "control_response", "response": {"subtype": "error", "request_id": "open-kritt-models"}}
    )
    with pytest.raises(ClaudeCatalogError):
        runner_with_process(monkeypatch, [error + "\n"], {}).discover(str(tmp_path))
    with pytest.raises(ClaudeCatalogError):
        runner_with_process(monkeypatch, [control_response([])], {}).discover(str(tmp_path))
    with pytest.raises(ClaudeCatalogError):
        runner_with_process(monkeypatch, [], {}).discover(str(tmp_path))


def test_discover_requires_a_subscription_credential(tmp_path):
    runner = ClaudeCodeRunner(prepare_credentials=lambda *a, **k: None, popen=pytest.fail)
    with pytest.raises(ClaudeCatalogError):
        runner.discover(str(tmp_path))


def probe_runner(stdout, returncode=0, recorded=None, exc=None):
    recorded = recorded if recorded is not None else {}

    def run(command, **kwargs):
        recorded["command"] = command
        recorded["env"] = kwargs["env"]
        recorded["input"] = kwargs["input"]
        if exc:
            raise exc
        return subprocess.CompletedProcess(command, returncode, stdout=stdout, stderr="")

    return ClaudeCodeRunner(run_process=run, prepare_credentials=fake_prepare([]))


def result_json(**fields):
    return json.dumps({"type": "result", **fields})


def test_probe_verifies_only_when_the_requested_model_answers(monkeypatch, tmp_path):
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "token-should-not-leak")
    recorded = {}
    ok = result_json(is_error=False, result="OK", modelUsage={MYTHOS: {"outputTokens": 1}})
    assert probe_runner(ok, recorded=recorded).probe(str(tmp_path), MYTHOS) == "verified"
    command = recorded["command"]
    assert command[command.index("--model") + 1] == MYTHOS
    assert command[command.index("--effort") + 1] == "low"
    assert command[command.index("--tools") + 1] == ""
    assert "ANTHROPIC_AUTH_TOKEN" not in recorded["env"]
    assert recorded["input"] == "Reply with OK."


def test_probe_never_accepts_a_substituted_model(tmp_path):
    other = result_json(is_error=False, result="OK", modelUsage={"claude-example-large": {}})
    assert probe_runner(other).probe(str(tmp_path), MYTHOS) == "denied"


def test_probe_classifies_provider_denial_and_transient_failures(tmp_path):
    denied = result_json(is_error=True, result="API Error: 404 model not available for your organization")
    limited = result_json(is_error=True, result="Claude usage limit reached; resets at 5pm")
    assert probe_runner(denied, returncode=1).probe(str(tmp_path), MYTHOS) == "denied"
    assert probe_runner(limited, returncode=1).probe(str(tmp_path), MYTHOS) == "unknown"
    assert probe_runner("", exc=subprocess.TimeoutExpired("claude", 1)).probe(str(tmp_path), MYTHOS) == "unknown"
    assert probe_runner("garbage", returncode=1).probe(str(tmp_path), MYTHOS) == "denied"


# --- catalog assembly ------------------------------------------------------------


class FakeRunner:
    def __init__(self, discovered=None, probes=None):
        self.discovered = discovered or {}
        self.probes = probes or {}
        self.discover_calls = []
        self.probe_calls = []

    def discover(self, home):
        self.discover_calls.append(home)
        value = self.discovered.get(home, parse_initialize_models(SDK_MODELS))
        if isinstance(value, Exception):
            raise value
        return value

    def probe(self, home, model):
        self.probe_calls.append((home, model))
        outcome = self.probes.get((home, model), "verified")
        return outcome.pop(0) if isinstance(outcome, list) else outcome


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


def ids(models):
    return [m["id"] for m in models]


def test_fetch_keeps_existing_models_and_default_and_adds_discovered_and_verified():
    runner = FakeRunner()
    catalog = ClaudeSubscriptionCatalog(runner=runner, clock=Clock())
    models, default = catalog.fetch(["/a"], [MYTHOS])

    assert ids(models)[: len(BASELINE_MODELS)] == [m["id"] for m in BASELINE_MODELS]
    assert ids(models)[len(BASELINE_MODELS) :] == ["claude-example-large", "claude-example-small", MYTHOS]
    assert default == BASELINE_DEFAULT_MODEL
    assert [m["id"] for m in models if m["isDefault"]] == [BASELINE_DEFAULT_MODEL]
    mythos = models[-1]
    assert mythos["label"] == "Mythos 5.2"
    assert mythos["thinkingEfforts"] == ["low", "medium", "high", "xhigh", "max"]


def test_fetch_offers_a_gated_model_only_when_every_login_is_entitled():
    runner = FakeRunner(probes={("/b", MYTHOS): "denied"})
    models, _ = ClaudeSubscriptionCatalog(runner=runner, clock=Clock()).fetch(["/a", "/b"], [MYTHOS])
    assert MYTHOS not in ids(models)


def test_fetch_without_gated_models_makes_no_model_requests():
    runner = FakeRunner()
    ClaudeSubscriptionCatalog(runner=runner, clock=Clock()).fetch(["/a"], [])
    assert runner.probe_calls == []


def test_fetch_intersects_discovery_across_logins():
    only_opus = [{"id": "claude-example-large", "label": "Example Large", "thinkingEfforts": ["low", "high"]}]
    runner = FakeRunner(discovered={"/b": only_opus})
    models, _ = ClaudeSubscriptionCatalog(runner=runner, clock=Clock()).fetch(["/a", "/b"], [])
    extra = models[len(BASELINE_MODELS) :]
    assert extra == [
        {"id": "claude-example-large", "label": "Example Large", "thinkingEfforts": ["low", "high"], "isDefault": False}
    ]


def test_verification_is_cached_and_renewed_after_its_ttl():
    clock = Clock()
    runner = FakeRunner()
    catalog = ClaudeSubscriptionCatalog(runner=runner, clock=clock, verification_ttl_seconds=3600)
    catalog.fetch(["/a"], [MYTHOS])
    catalog.fetch(["/a"], [MYTHOS])
    assert runner.probe_calls == [("/a", MYTHOS)]
    clock.now += 3601
    catalog.fetch(["/a"], [MYTHOS])
    assert len(runner.probe_calls) == 2


def test_transient_probe_failure_keeps_the_previous_answer_and_denial_removes_access():
    clock = Clock()
    runner = FakeRunner(probes={("/a", MYTHOS): ["verified", "unknown", "denied"]})
    catalog = ClaudeSubscriptionCatalog(runner=runner, clock=clock, verification_ttl_seconds=60)
    assert MYTHOS in ids(catalog.fetch(["/a"], [MYTHOS])[0])
    clock.now += 61
    assert MYTHOS in ids(catalog.fetch(["/a"], [MYTHOS])[0])
    clock.now += 61
    assert MYTHOS not in ids(catalog.fetch(["/a"], [MYTHOS])[0])


def test_unknown_first_probe_does_not_offer_the_model():
    runner = FakeRunner(probes={("/a", MYTHOS): "unknown"})
    models, _ = ClaudeSubscriptionCatalog(runner=runner, clock=Clock()).fetch(["/a"], [MYTHOS])
    assert MYTHOS not in ids(models)


def test_discovery_failure_keeps_cached_result_but_fails_without_one():
    clock = Clock()
    runner = FakeRunner()
    catalog = ClaudeSubscriptionCatalog(runner=runner, clock=clock, discovery_ttl_seconds=60)
    first = catalog.fetch(["/a"], [])
    runner.discovered["/a"] = ClaudeCatalogError("down")
    clock.now += 61
    assert catalog.fetch(["/a"], []) == first
    with pytest.raises(ClaudeCatalogError):
        ClaudeSubscriptionCatalog(runner=runner, clock=clock).fetch(["/a"], [])
    with pytest.raises(ClaudeCatalogError):
        catalog.fetch([], [])


# --- refresher wiring --------------------------------------------------------------


class FakeConnection:
    def commit(self):
        pass


class FakeDatabase:
    def __init__(self):
        self.catalogs = []
        self.errors = []

    @contextmanager
    def connect(self):
        yield FakeConnection()

    def upsert_model_catalog(self, conn, *, provider, models, default_model):
        self.catalogs.append((provider, models, default_model))

    def record_model_catalog_error(self, conn, *, provider, error):
        self.errors.append((provider, error))


def logged_in_home(tmp_path):
    home = tmp_path / "account" / ".claude"
    home.mkdir(parents=True)
    (home / ".credentials.json").write_text("{}")
    return str(home)


SUBSCRIPTION_CATALOG = ([{"id": MYTHOS, "label": "Mythos 5.2", "thinkingEfforts": ["high"], "isDefault": True}], MYTHOS)


def test_refresher_uses_subscription_discovery_without_an_api_key(tmp_path):
    db = FakeDatabase()
    home = logged_in_home(tmp_path)
    seen = []
    refresher = ModelCatalogRefresher(
        db,
        env={},
        claude_homes=lambda: [home],
        fetch_claude_subscription=lambda: seen.append(1) or SUBSCRIPTION_CATALOG,
    )
    assert refresher.refresh() == {"claude": True}
    assert db.catalogs == [("claude", SUBSCRIPTION_CATALOG[0], MYTHOS)]


def test_refresher_prefers_the_api_key_catalog_when_configured(tmp_path):
    db = FakeDatabase()
    home = logged_in_home(tmp_path)
    api = ([{"id": "claude-opus-5", "label": "Opus 5", "thinkingEfforts": [], "isDefault": True}], "claude-opus-5")
    refresher = ModelCatalogRefresher(
        db,
        env={"ANTHROPIC_API_KEY": "key"},
        claude_homes=lambda: [home],
        fetch_anthropic=lambda: api,
        fetch_claude_subscription=pytest.fail,
    )
    assert refresher.refresh() == {"claude": True}
    assert db.catalogs[0][2] == "claude-opus-5"


def test_refresher_skips_claude_without_a_login_or_when_disabled(tmp_path, monkeypatch):
    db = FakeDatabase()
    empty = tmp_path / "empty" / ".claude"
    empty.mkdir(parents=True)
    assert (
        ModelCatalogRefresher(
            db, env={}, claude_homes=lambda: [str(empty)], fetch_claude_subscription=pytest.fail
        ).refresh()
        == {}
    )
    assert ModelCatalogRefresher(db, env={}, fetch_claude_subscription=pytest.fail).refresh() == {}
    monkeypatch.setenv(claude_catalog.SUBSCRIPTION_DISCOVERY_ENV, "false")
    home = logged_in_home(tmp_path)
    assert (
        ModelCatalogRefresher(db, env={}, claude_homes=lambda: [home], fetch_claude_subscription=pytest.fail).refresh()
        == {}
    )
    assert db.catalogs == []


def test_refresher_records_subscription_failures_without_details(tmp_path):
    db = FakeDatabase()
    home = logged_in_home(tmp_path)

    def failing():
        raise ClaudeCatalogError("secret detail")

    assert ModelCatalogRefresher(
        db, env={}, claude_homes=lambda: [home], fetch_claude_subscription=failing
    ).refresh() == {"claude": False}
    assert db.catalogs == []
    assert db.errors and "secret" not in db.errors[0][1]


def test_catalog_logins_are_the_active_accounts_jobs_rotate_across(tmp_path, monkeypatch):
    monkeypatch.delenv("ENGINE_CLAUDE_HOME", raising=False)
    monkeypatch.setenv("OPEN_KRITT_PROVIDER_CREDENTIALS_PATH", str(tmp_path / "providers.json"))
    first, second = tmp_path / "one" / ".claude", tmp_path / "two" / ".claude"
    monkeypatch.setenv("CLAUDE_HOME", f"{first},{second}")
    activity = tmp_path / "account-activity.json"
    assert configured_claude_homes() == [str(first), str(second)]

    activity.write_text(
        json.dumps({"version": 1, "accounts": [{"provider": "claude", "path": str(first), "active": False}]})
    )
    assert configured_claude_homes() == [str(second)]

    # Unreadable preferences block job assignment, so discovery uses no login either.
    activity.write_text("{invalid")
    assert configured_claude_homes() == []
