import json
import time

import pytest

from open_kritt_engine import codex_access, harnesses, model_catalog
from open_kritt_engine import worker as worker_module
from open_kritt_engine.harnesses import (
    NON_RETRYABLE_HARNESS_FAILURES,
    CodexHarness,
    HarnessError,
    HarnessResult,
    _classify_harness_output,
    codex_exec_command,
    harness_failure_retry_count,
)
from open_kritt_engine.models import ModelSelection, model_selection_for_depth, post_processing_model_selection


def _entry(model, programs, availability="available"):
    return {
        "model": model,
        "displayName": model,
        "supportedReasoningEfforts": [{"reasoningEffort": "high"}],
        "availableAccessPrograms": {"cyber": programs, "daybreakAvailability": availability},
    }


def _codex_scan(program=None, **overrides):
    configuration = {} if program is None else {"codex_access_program": program}
    scan = {
        "model": "gpt-6-sol",
        "model_provider": "codex",
        "harness": "codex",
        "thinking_effort": "high",
        "configuration": configuration,
    }
    scan.update(overrides)
    return scan


# --- catalog -----------------------------------------------------------------


def test_catalog_access_programs_maps_provider_names_to_cli_values():
    assert codex_access.catalog_access_programs(_entry("m", ["daybreakBlue", "standard"])) == [
        "standard",
        "daybreak_blue",
    ]
    assert codex_access.catalog_access_programs(_entry("m", ["standard", "somethingNew"])) == ["standard"]
    assert codex_access.catalog_access_programs({"model": "m"}) == []
    assert codex_access.catalog_access_programs({"availableAccessPrograms": {"cyber": "daybreakBlue"}}) == []


def test_normalized_catalog_keeps_only_reported_programs():
    models, _ = model_catalog.normalize_catalog_models(
        [
            _entry("gpt-6-sol", ["standard", "daybreakBlue"]),
            _entry("gpt-6.2-astra", ["standard"], "unavailableForModel"),
            {"model": "legacy", "displayName": "Legacy"},
        ]
    )
    by_id = {model["id"]: model for model in models}
    assert by_id["gpt-6-sol"]["accessPrograms"] == ["standard", "daybreak_blue"]
    assert by_id["gpt-6.2-astra"]["accessPrograms"] == ["standard"]
    assert "accessPrograms" not in by_id["legacy"]


def _patch_logins(monkeypatch, per_home):
    monkeypatch.setattr("open_kritt_engine.workspace.codex_homes_from_value", lambda raw: list(per_home))

    class _Home:
        def __init__(self, env):
            self.env = env

        def __enter__(self):
            return self.env

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(model_catalog, "isolated_codex_home", _Home)

    def fetch(env, timeout):
        result = per_home[env["CODEX_HOME"]]
        if isinstance(result, Exception):
            raise result
        return model_catalog.normalize_catalog_models(result)

    monkeypatch.setattr(model_catalog, "_fetch_codex_models_from_env", fetch)


def test_programs_are_offered_when_an_enabled_login_allows_them_and_remembered_per_login(monkeypatch):
    model_catalog._LOGIN_ACCESS_PROGRAMS.clear()
    _patch_logins(
        monkeypatch,
        {
            "/a/.codex": [
                _entry("gpt-6-sol", ["standard", "daybreakBlue"]),
                _entry("gpt-6-luna", ["standard", "daybreakBlue"]),
            ],
            "/b/.codex": [_entry("gpt-6-sol", ["standard", "daybreakBlue"]), _entry("gpt-6-luna", ["standard"])],
        },
    )
    models, _ = model_catalog.normalize_catalog_models(
        [_entry("gpt-6-sol", ["standard", "daybreakBlue"]), _entry("gpt-6-luna", ["standard", "daybreakBlue"])]
    )
    result = model_catalog._apply_codex_access_programs(models, {"ENGINE_CODEX_HOME": "/a/.codex,/b/.codex"}, 5)
    by_id = {model["id"]: model for model in result}
    assert by_id["gpt-6-sol"]["accessPrograms"] == ["standard", "daybreak_blue"]
    # Offered because login a has it; account selection routes such jobs to login a only.
    assert by_id["gpt-6-luna"]["accessPrograms"] == ["standard", "daybreak_blue"]
    assert model_catalog.login_access_programs("/a/.codex")["gpt-6-luna"] == ["standard", "daybreak_blue"]
    assert model_catalog.login_access_programs("/b/.codex")["gpt-6-luna"] == ["standard"]


def test_a_failed_login_lookup_without_an_earlier_answer_leaves_its_programs_undecided(monkeypatch):
    model_catalog._LOGIN_ACCESS_PROGRAMS.clear()
    _patch_logins(
        monkeypatch,
        {
            "/a/.codex": [_entry("gpt-6-sol", ["standard"])],
            "/b/.codex": model_catalog.ModelCatalogError("boom"),
        },
    )
    models, _ = model_catalog.normalize_catalog_models([_entry("gpt-6-sol", ["standard", "daybreakBlue"])])
    result = model_catalog._apply_codex_access_programs(models, {"ENGINE_CODEX_HOME": "/a/.codex,/b/.codex"}, 5)
    stripped = {key: value for key, value in models[0].items() if key != "accessPrograms"}
    # Only what the readable login confirms is offered; what login b might add is undecided, so
    # jobs that need it wait instead of failing, and are never routed to the unread login.
    assert result == [
        {**stripped, "accessPrograms": ["standard"], "accessProgramsUnknown": ["daybreak_blue", "daybreak_red"]}
    ]
    assert codex_access.allowed_programs_for_model(result, "gpt-6-sol") == ["standard"]
    assert model_catalog.login_access_programs("/b/.codex") is None


def test_kill_switch_removes_programs_from_catalog():
    models, _ = model_catalog.normalize_catalog_models([_entry("gpt-6-sol", ["standard", "daybreakBlue"])])
    result = model_catalog._apply_codex_access_programs(models, {"ENGINE_CODEX_ACCESS_PROGRAMS": "false"}, 5)
    assert "accessPrograms" not in result[0]


def test_allowed_programs_for_model_reads_stored_catalog():
    models = [{"id": "gpt-6-sol", "accessPrograms": ["standard", "daybreak_blue", "bogus"]}, {"id": "other"}]
    assert codex_access.allowed_programs_for_model(models, "gpt-6-sol") == ["standard", "daybreak_blue"]
    assert codex_access.allowed_programs_for_model(models, "other") == []
    assert codex_access.allowed_programs_for_model(models, "missing") == []
    assert codex_access.allowed_programs_for_model("nope", "gpt-6-sol") == []


# --- scan configuration -> model selection ----------------------------------------


def test_default_scan_keeps_provider_default_access():
    assert model_selection_for_depth(_codex_scan()).access_program is None
    assert post_processing_model_selection(_codex_scan()).access_program is None


def test_program_applies_to_codex_steps_and_codex_post_processing():
    scan = _codex_scan("daybreak_blue")
    assert model_selection_for_depth(scan, 2).access_program == "daybreak_blue"
    assert post_processing_model_selection(scan).access_program == "daybreak_blue"


def test_program_never_reaches_other_providers():
    scan = _codex_scan(
        "daybreak_blue",
        model_overrides={"1": {"model": "claude-x", "model_provider": "claude", "harness": "claude-code"}},
    )
    scan["configuration"].update(
        {
            "post_processing_model": "claude-x",
            "post_processing_model_provider": "claude",
            "post_processing_harness": "claude-code",
        }
    )
    assert model_selection_for_depth(scan, 1).access_program is None
    assert model_selection_for_depth(scan, 2).access_program == "daybreak_blue"
    assert post_processing_model_selection(scan).access_program is None


def test_unknown_stored_program_is_kept_so_jobs_fail_closed():
    assert model_selection_for_depth(_codex_scan("daybreak_purple")).access_program == "daybreak_purple"


# --- command construction --------------------------------------------------------


def _command(**kwargs):
    defaults = dict(
        repo_dir="/repo",
        model="gpt-6-sol",
        schema_path="/s.json",
        output_path="/o.json",
        model_provider="codex",
        thinking_effort="high",
        allow_tools=True,
    )
    defaults.update(kwargs)
    return codex_exec_command(**defaults)


def test_flag_is_passed_only_when_a_program_is_selected():
    assert "--cyber-access-program" not in _command()
    command = _command(cyber_access_program="daybreak_blue")
    index = command.index("--cyber-access-program")
    assert command[index + 1] == "daybreak_blue"
    assert command.index("exec") < index
    tool_free = _command(cyber_access_program="daybreak_blue", allow_tools=False)
    assert tool_free[tool_free.index("--cyber-access-program") + 1] == "daybreak_blue"


def test_unsupported_program_value_is_rejected_before_running():
    with pytest.raises(HarnessError) as error:
        _command(cyber_access_program="daybreak_purple")
    assert error.value.code == "access_program_unavailable"


# --- pre-run checks ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("program", "allowed", "provider", "env"),
    [
        ("daybreak_blue", ["standard"], "codex", {}),
        ("daybreak_blue", None, "codex", {}),
        ("daybreak_red", ["standard", "daybreak_blue"], "codex", {}),
        ("daybreak_blue", ["standard", "daybreak_blue"], "openrouter", {}),
        ("daybreak_blue", ["standard", "daybreak_blue"], "codex", {"ENGINE_CODEX_ACCESS_PROGRAMS": "false"}),
    ],
)
def test_unsupported_configurations_fail_closed_without_running(monkeypatch, program, allowed, provider, env):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(harnesses, "_run_process", lambda *a, **k: pytest.fail("Codex must not be started"))
    harness = CodexHarness(60, model_provider=provider, cyber_access_program=program, allowed_access_programs=allowed)
    with pytest.raises(HarnessError) as error:
        harness.run(prompt="p", schema={}, repo_dir="/repo", model="gpt-6-sol")
    assert error.value.code == "access_program_unavailable"
    assert error.value.retryable is False
    assert harness_failure_retry_count(error.value, retry_count=3, cyber_safety_retry_count=3) == 0


def test_new_failure_codes_are_non_retryable():
    assert {"access_program_unavailable", "access_program_unverified"} <= NON_RETRYABLE_HARNESS_FAILURES


def test_provider_access_errors_are_classified_without_masking_safety_refusals():
    assert (
        _classify_harness_output('{"error":"Daybreak isn\'t available for this model"}') == "access_program_unavailable"
    )
    refusal = (
        "This content was flagged for possible cybersecurity risk. Confirm that the access_programs.cyber "
        "parameter is set to the appropriate tier, and note that some requests are still limited."
    )
    assert _classify_harness_output(refusal) == "cyber_safety_blocked"


# --- post-run verification ----------------------------------------------------------------


def _write_session(home, turns):
    session_dir = home / "sessions" / "2026" / "12" / "05"
    session_dir.mkdir(parents=True)
    lines = [json.dumps({"type": "session_meta", "payload": {"id": "t"}})]
    for model, program in turns:
        payload = {"model": model, "effort": "high"}
        if program is not None:
            payload["cyber_access_program"] = program
        lines.append(json.dumps({"type": "turn_context", "payload": payload}))
    (session_dir / "rollout.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_session_evidence_reports_models_and_programs(tmp_path):
    _write_session(tmp_path, [("gpt-6-sol", "daybreak_blue"), ("gpt-6-sol", "daybreak_blue")])
    evidence = codex_access.session_evidence(str(tmp_path), time.time())
    assert evidence == {
        "source": "codex_session_turn_context",
        "turns": 2,
        "models": ["gpt-6-sol"],
        "cyberAccessPrograms": ["daybreak_blue"],
    }
    assert codex_access.access_program_mismatch("daybreak_blue", evidence) is None


def test_session_evidence_ignores_old_files(tmp_path):
    _write_session(tmp_path, [("gpt-6-sol", "standard")])
    assert codex_access.session_evidence(str(tmp_path), time.time() + 3600) is None


@pytest.mark.parametrize(
    "turns",
    [
        [("gpt-6-sol", "standard")],
        [("gpt-6-sol", "daybreak_blue"), ("gpt-6-sol", "standard")],
        [("gpt-6-sol", None)],
        [],
    ],
)
def test_requested_program_must_be_proven_by_session(tmp_path, turns):
    if turns:
        _write_session(tmp_path, turns)
    harness = CodexHarness(60, model_provider="codex", cyber_access_program="daybreak_blue")
    with pytest.raises(HarnessError) as error:
        harness._with_access_evidence(
            HarnessResult(payload={"ok": True}, usage={"input_tokens": 1}),
            codex_home=str(tmp_path),
            started_at=time.time(),
            allow_tools=True,
        )
    assert error.value.code == "access_program_unverified"
    assert error.value.retryable is False


def test_verified_run_records_program_and_served_model(tmp_path):
    _write_session(tmp_path, [("gpt-6-sol", "daybreak_blue")])
    harness = CodexHarness(60, model_provider="codex", cyber_access_program="daybreak_blue")
    result = harness._with_access_evidence(
        HarnessResult(payload={"ok": True}, usage={"input_tokens": 1}),
        codex_home=str(tmp_path),
        started_at=time.time(),
        allow_tools=True,
    )
    assert result.usage["input_tokens"] == 1
    assert result.usage["codexAccess"]["requestedCyberAccessProgram"] == "daybreak_blue"
    assert result.usage["codexAccess"]["codexSession"]["models"] == ["gpt-6-sol"]
    assert result.usage["codexAccess"]["codexSession"]["cyberAccessPrograms"] == ["daybreak_blue"]


def test_default_runs_record_evidence_without_enforcing(tmp_path):
    _write_session(tmp_path, [("gpt-6.2-sol", "standard")])
    result = CodexHarness(60, model_provider="codex")._with_access_evidence(
        HarnessResult(payload={"ok": True}),
        codex_home=str(tmp_path),
        started_at=time.time(),
        allow_tools=True,
    )
    assert result.usage["codexAccess"]["requestedCyberAccessProgram"] == "provider_default"
    assert result.usage["codexAccess"]["codexSession"]["cyberAccessPrograms"] == ["standard"]


def test_tool_free_runs_record_that_evidence_is_unavailable(tmp_path):
    result = CodexHarness(60, model_provider="codex", cyber_access_program="daybreak_blue")._with_access_evidence(
        HarnessResult(payload={"ok": True}),
        codex_home=str(tmp_path),
        started_at=time.time(),
        allow_tools=False,
    )
    assert result.usage["codexAccess"]["codexSession"]["source"] == "unavailable"


def test_full_run_passes_flag_and_verifies_session(monkeypatch, tmp_path):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    commands = []

    def fake_run(cmd, prompt, cwd, timeout, env=None):
        commands.append(cmd)
        output = cmd[cmd.index("-o") + 1]
        with open(output, "w", encoding="utf-8") as handle:
            json.dump({"results": []}, handle)
        _write_session(home / ".codex", [("gpt-6-sol", "daybreak_blue")])

        class Proc:
            stdout = '{"type":"turn.completed","usage":{"input_tokens":3,"output_tokens":2}}\n'
            stderr = ""
            returncode = 0

        return Proc()

    monkeypatch.setattr(harnesses, "_run_process", fake_run)
    harness = CodexHarness(
        60,
        model_provider="codex",
        cyber_access_program="daybreak_blue",
        allowed_access_programs=["standard", "daybreak_blue"],
    )
    result = harness.run(
        prompt="p",
        schema={"type": "object"},
        repo_dir=str(tmp_path),
        model="gpt-6-sol",
        env={"HOME": str(home), "CODEX_HOME": str(home / ".codex")},
        allow_tools=False,
    )
    assert commands and commands[0][commands[0].index("--cyber-access-program") + 1] == "daybreak_blue"
    assert result.payload["results"] == []
    assert result.usage["codexAccess"]["requestedCyberAccessProgram"] == "daybreak_blue"


# --- worker ------------------------------------------------------------------------------


class _FakeConn:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeDb:
    def __init__(self, models=None, error=None):
        self.models = models
        self.error = error

    def connect(self):
        return _FakeConn()

    def load_model_catalog_models(self, conn, *, provider):
        assert provider == "codex"
        if self.error:
            raise self.error
        return self.models


def _allowed(db, selection):
    engine = worker_module.Worker.__new__(worker_module.Worker)
    engine.db = db
    return worker_module.Worker._allowed_access_programs(engine, selection)


def _state(db, selection):
    engine = worker_module.Worker.__new__(worker_module.Worker)
    engine.db = db
    return worker_module.Worker._access_program_state(engine, selection)


def test_worker_reads_programs_from_latest_catalog():
    selection = ModelSelection("gpt-6-sol", "codex", "codex", "high", access_program="daybreak_blue")
    db = _FakeDb([{"id": "gpt-6-sol", "accessPrograms": ["standard", "daybreak_blue"]}])
    assert _allowed(db, selection) == ["standard", "daybreak_blue"]
    assert _allowed(db, ModelSelection("gpt-6-sol", "codex", "codex", "high")) is None
    assert _allowed(_FakeDb(error=RuntimeError("db down")), selection) == []
    assert _state(_FakeDb(error=RuntimeError("db down")), selection) == ([], ["daybreak_blue"])
    assert _state(db, selection) == (["standard", "daybreak_blue"], [])
    unknown = _FakeDb([{"id": "gpt-6-sol", "accessProgramsUnknown": ["standard", "daybreak_blue", "bogus"]}])
    assert _state(unknown, selection) == ([], ["standard", "daybreak_blue"])


def test_catalog_refresh_reads_the_stale_window_live_from_runtime_settings(monkeypatch, tmp_path):
    import threading

    runtime_path = tmp_path / "engine-runtime.env"
    monkeypatch.setenv("ENGINE_RUNTIME_CONFIG_PATH", str(runtime_path))
    monkeypatch.delenv("ENGINE_CODEX_ACCESS_PROGRAM_STALE_SECONDS", raising=False)
    monkeypatch.setattr(worker_module, "provider_environment", lambda: {})
    seen = []
    engine = worker_module.Worker.__new__(worker_module.Worker)
    engine.config = type("Config", (), {"data_dir": str(tmp_path)})()
    engine.model_catalog_refresher = type("Refresher", (), {"refresh": lambda self, env: seen.append(dict(env))})()
    engine._model_catalog_refresh_lock = threading.Lock()

    def refresh():
        engine._model_catalog_refresh_lock.acquire()
        worker_module.Worker._refresh_model_catalogs(engine)
        return seen[-1].get("ENGINE_CODEX_ACCESS_PROGRAM_STALE_SECONDS")

    runtime_path.write_text("ENGINE_CODEX_HOME=/root/.codex\n", encoding="utf-8")
    assert refresh() is None, "unset: the catalog applies its 30 minute default"
    monkeypatch.setenv("ENGINE_CODEX_ACCESS_PROGRAM_STALE_SECONDS", "900")
    assert refresh() == "900"
    runtime_path.write_text(
        "ENGINE_CODEX_HOME=/root/.codex\nENGINE_CODEX_ACCESS_PROGRAM_STALE_SECONDS=120\n", encoding="utf-8"
    )
    assert refresh() == "120", "the runtime settings file wins and applies without a restart"


def test_catalog_refresh_leaves_out_disabled_logins(monkeypatch, tmp_path):
    """A login switched off in Accounts neither contributes programs nor is read for the catalog."""

    import threading

    runtime_path = tmp_path / "engine-runtime.env"
    monkeypatch.setenv("ENGINE_RUNTIME_CONFIG_PATH", str(runtime_path))
    monkeypatch.setattr(worker_module, "provider_environment", lambda: {"CODEX_HOME": "/root/.codex"})
    seen = []
    engine = worker_module.Worker.__new__(worker_module.Worker)
    engine.config = type("Config", (), {"data_dir": str(tmp_path)})()
    engine.model_catalog_refresher = type("Refresher", (), {"refresh": lambda self, env: seen.append(dict(env))})()
    engine._model_catalog_refresh_lock = threading.Lock()

    def refresh():
        engine._model_catalog_refresh_lock.acquire()
        worker_module.Worker._refresh_model_catalogs(engine)
        return seen[-1]

    first, second = tmp_path / "a" / ".codex", tmp_path / "b" / ".codex"
    for home in (first, second):
        home.mkdir(parents=True)
        (home / "auth.json").write_text("{}", encoding="utf-8")
    homes = f"ENGINE_CODEX_HOME={first},{second}\n"
    runtime_path.write_text(homes, encoding="utf-8")
    assert refresh()["ENGINE_CODEX_HOME"] == f"{first},{second}"
    runtime_path.write_text(homes + f"ENGINE_CODEX_DISABLED_HOMES={second}\n", encoding="utf-8")
    assert refresh()["ENGINE_CODEX_HOME"] == str(first), "applies live, without a restart"
    runtime_path.write_text(homes + f"ENGINE_CODEX_DISABLED_HOMES={first},{second}\n", encoding="utf-8")
    env = refresh()
    assert env["ENGINE_CODEX_HOME"] == "" and "CODEX_HOME" not in env, "no fallback to the default login"
