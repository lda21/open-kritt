import json

import pytest

from loadtest.api import Api
from loadtest.cmd import Result
from loadtest.psql import PSQL_SCRIPT, Psql, QueryError, ReadOnlyViolation, assert_select_only
from loadtest.settings import (
    DockerRuntimeFile,
    LocalRuntimeFile,
    SettingsError,
    SettingsGuard,
    parse_env,
    set_keys,
)

from .fakes import FakeRunner

ORIGINAL = """# open-kritt live engine runtime config
ENGINE_WORKER_COUNT=6
ENGINE_WORKERS_PER_ACCOUNT=15
export ENGINE_MAX_CONCURRENT_SCANS="2"
ENGINE_CODEX_HOME=/root/.codex
"""


def test_set_keys_changes_only_named_keys_and_can_remove():
    text = set_keys(ORIGINAL, {"ENGINE_WORKER_COUNT": "8", "ENGINE_CONCURRENCY_MODE": "fixed"})
    values = parse_env(text)
    assert values["ENGINE_WORKER_COUNT"] == "8"
    assert values["ENGINE_CONCURRENCY_MODE"] == "fixed"
    assert values["ENGINE_CODEX_HOME"] == "/root/.codex"
    assert text.startswith("# open-kritt live engine runtime config\n")
    removed = parse_env(set_keys(text, {"ENGINE_CONCURRENCY_MODE": None}))
    assert "ENGINE_CONCURRENCY_MODE" not in removed
    assert parse_env(ORIGINAL)["ENGINE_MAX_CONCURRENT_SCANS"] == "2"


def _guard(tmp_path, text=ORIGINAL):
    runtime = tmp_path / "engine-runtime.env"
    runtime.write_text(text)
    return runtime, SettingsGuard(LocalRuntimeFile(str(runtime)), str(tmp_path / "journal.json"), log=lambda m: None)


def test_guard_applies_live_settings_and_restores_bytes(tmp_path):
    runtime, guard = _guard(tmp_path)
    guard.begin()
    guard.apply({"ENGINE_WORKER_COUNT": 4, "ENGINE_CONCURRENCY_MODE": "fixed"})
    guard.apply({"ENGINE_WORKER_COUNT": 8})
    assert parse_env(runtime.read_text())["ENGINE_WORKER_COUNT"] == "8"
    journal = json.loads((tmp_path / "journal.json").read_text())
    assert journal["touched"] == {"ENGINE_WORKER_COUNT": "6", "ENGINE_CONCURRENCY_MODE": None}
    result = guard.restore()
    assert result["ok"] and "byte for byte" in result["method"]
    assert runtime.read_text() == ORIGINAL
    assert guard.restore()["ok"]  # idempotent


def test_guard_restores_keys_when_someone_else_edited_the_file(tmp_path):
    runtime, guard = _guard(tmp_path)
    guard.begin()
    guard.apply({"ENGINE_WORKER_COUNT": 12, "ENGINE_CONCURRENCY_MODE": "adaptive"})
    runtime.write_text(runtime.read_text() + "ENGINE_RETRY_COUNT=3\n")  # a Settings-page edit meanwhile
    result = guard.restore()
    values = parse_env(runtime.read_text())
    assert result["ok"] and "someone else" in result["method"]
    assert values["ENGINE_WORKER_COUNT"] == "6"
    assert "ENGINE_CONCURRENCY_MODE" not in values
    assert values["ENGINE_RETRY_COUNT"] == "3"


def test_guard_never_touches_the_per_account_gate_or_restart_settings(tmp_path):
    runtime, guard = _guard(tmp_path)
    guard.begin()
    with pytest.raises(SettingsError):
        guard.apply({"ENGINE_WORKERS_PER_ACCOUNT": 30})
    with pytest.raises(SettingsError):
        guard.apply({"ENGINE_WORKSPACE_SETUP_CONCURRENCY": 8})
    assert runtime.read_text() == ORIGINAL


def test_unrestored_journal_blocks_a_new_run_and_restore_command_fixes_it(tmp_path):
    runtime, guard = _guard(tmp_path)
    guard.begin()
    guard.apply({"ENGINE_WORKER_COUNT": 15})
    # The process is killed hard here: no restore ran.
    fresh = SettingsGuard(LocalRuntimeFile(str(runtime)), str(tmp_path / "journal.json"), log=lambda m: None)
    with pytest.raises(SettingsError):
        fresh.begin()
    recovered = SettingsGuard.from_journal(
        LocalRuntimeFile(str(runtime)), str(tmp_path / "journal.json"), log=lambda m: None
    )
    assert recovered.restore()["ok"]
    assert runtime.read_text() == ORIGINAL
    assert json.loads((tmp_path / "journal.json").read_text())["restored"] is True


def test_docker_runtime_file_reads_and_replaces_through_exec():
    state = {"text": ORIGINAL}

    def handler(argv, input_text):
        assert argv[:2] == ["docker", "exec"]
        if "-i" in argv:
            state["text"] = input_text
            return Result(0, "", "")
        return Result(0, state["text"], "")

    runner = FakeRunner(handler)
    store = DockerRuntimeFile("open-kritt-engine", "/data/engine-runtime.env", runner=runner)
    assert store.read() == ORIGINAL
    store.write("ENGINE_WORKER_COUNT=2\n")
    assert state["text"] == "ENGINE_WORKER_COUNT=2\n"
    assert all("/data/engine-runtime.env" in argv for argv, _ in runner.calls)


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE public.scans SET status = 'stopped'",
        "SELECT 1; DELETE FROM public.scans",
        "WITH x AS (DELETE FROM workflows.step_results RETURNING id) SELECT * FROM x",
        "SELECT pg_terminate_backend(1)",
        "SELECT set_config('x', 'y', false)",
        "COPY public.scans TO '/tmp/x'",
    ],
)
def test_psql_guard_rejects_anything_but_one_select(sql):
    with pytest.raises(ReadOnlyViolation):
        assert_select_only(sql)


def test_psql_guard_allows_literals_and_identifiers_that_look_like_keywords():
    assert assert_select_only("SELECT 'update; delete' AS x, updated_at FROM public.security_assessments;")


def test_psql_runs_the_documented_command_with_sql_on_stdin_and_parses_json():
    def handler(argv, input_text):
        assert argv[:4] == ["docker", "exec", "-i", "open-kritt-db"]
        assert argv[-1] == PSQL_SCRIPT
        assert "json_agg" in input_text and "SELECT 1 AS a" in input_text
        return Result(0, '[{"a": 1}]\n', "")

    runner = FakeRunner(handler)
    assert Psql("open-kritt-db", runner).query("SELECT 1 AS a") == [{"a": 1}]
    argv, _ = runner.calls[0]
    assert not any("PASSWORD=" in part and "$POSTGRES_PASSWORD" not in part for part in argv)
    assert "default_transaction_read_only=on" in PSQL_SCRIPT


def test_psql_errors_are_short_and_do_not_echo_the_environment():
    runner = FakeRunner(lambda argv, input_text: Result(2, "", 'ERROR:  relation "x" does not exist\nLINE 1: ...'))
    with pytest.raises(QueryError) as info:
        Psql("db", runner).query("SELECT 1")
    assert "relation" in str(info.value) and "LINE" not in str(info.value)


def test_api_accepts_only_the_local_host():
    Api("http://127.0.0.1:3002")
    Api("http://localhost:3002")
    for url in ("http://example.com:3002", "http://10.0.0.5:3002", "file:///etc/passwd"):
        with pytest.raises(ValueError):
            Api(url)
    with pytest.raises(ValueError):
        Api("http://127.0.0.1:3002").set_scan_status(1, "completed")
