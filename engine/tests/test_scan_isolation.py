"""Tests for scan runner isolation: the web tools off switch and egress proxy mode."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from open_kritt_engine import harnesses, scan_isolation
from open_kritt_engine.harnesses import (
    ClaudeHarness,
    CodexHarness,
    CursorHarness,
    GrokBuildHarness,
    HarnessError,
    codex_exec_command,
)
from open_kritt_engine.runtime_config import ensure_runtime_config_file, parse_env_text, sync_runtime_config_file
from open_kritt_engine.schema import EXTRACTOR_HELPER_FIELD, output_schema

ISOLATION_ENV = (
    "ENGINE_DATA_DIR",
    "ENGINE_RUNTIME_CONFIG_PATH",
    "ENGINE_DISABLE_SCAN_WEB_TOOLS",
    "ENGINE_SCAN_EGRESS_MODE",
    "ENGINE_SCAN_EGRESS_PROXY_CONTAINER",
    "ENGINE_SCAN_EGRESS_PROXY_URL",
)
STUB = {EXTRACTOR_HELPER_FIELD: True, "stub": True, "stub_explanation": "No matching records.", "results": []}
CODEX_WEB_FEATURES = ("browser_use", "in_app_browser", "apps", "computer_use")
PROXY_URL = "http://open-kritt-egress-proxy:3128"


@pytest.fixture(autouse=True)
def clean_isolation_environment(monkeypatch):
    for name in ISOLATION_ENV:
        monkeypatch.delenv(name, raising=False)


def schema():
    return output_schema('{"thing":"string"}', multi_output=False)


@pytest.fixture
def runner_dirs(monkeypatch, tmp_path):
    """Make the real ``_scan_docker_command`` usable without Docker."""

    data_dir = tmp_path / "engine-data"
    repo_dir = data_dir / "jobs" / "metadata-41" / "workspace"
    home_dir = data_dir / "jobs" / "metadata-41" / "home"
    repo_dir.mkdir(parents=True)
    home_dir.mkdir(parents=True)
    monkeypatch.setenv("ENGINE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("ENGINE_DOCKER_DATA_DIR_HOST", str(tmp_path / "host-engine-data"))
    monkeypatch.setenv("ENGINE_SCAN_RUNNER_IMAGE", "runner-image")
    monkeypatch.setattr(
        harnesses.shutil,
        "which",
        lambda name, path=None: {"docker": "docker", "grok": "/usr/local/bin/grok"}.get(name),
    )
    return SimpleNamespace(data_dir=data_dir, repo_dir=repo_dir, home_dir=home_dir)


@pytest.fixture
def captured_runner(monkeypatch):
    """Record the harness command and the real Docker wrapper built around it."""

    captured = {"inner": [], "outer": [], "processes": []}
    real = harnesses._scan_docker_command

    def wrapper(cmd, repo_dir, env, **kwargs):
        captured["inner"].append(list(cmd))
        outer = real(cmd, repo_dir, env, **kwargs)
        captured["outer"].append(outer)
        return outer

    monkeypatch.setattr(harnesses, "_scan_docker_command", wrapper)
    return captured


def claude_process(captured):
    def fake(cmd, prompt, cwd, timeout, env=None):
        captured["processes"].append(cmd)
        return SimpleNamespace(
            stdout=json.dumps({"result": {"structured_output": STUB}, "usage": {"input_tokens": 1}}),
            stderr="",
            returncode=0,
        )

    return fake


def codex_process(captured):
    def fake(cmd, prompt, cwd, timeout, env=None):
        captured["processes"].append(cmd)
        inner = captured["inner"][-1]
        Path(inner[inner.index("-o") + 1]).write_text(json.dumps(STUB), encoding="utf-8")
        return SimpleNamespace(stdout="", stderr="", returncode=0)

    return fake


def run_claude(runner_dirs, *, allow_tools=True):
    return ClaudeHarness(timeout_seconds=5).run(
        prompt="prompt",
        schema=schema(),
        repo_dir=str(runner_dirs.repo_dir),
        model="claude-test",
        env={"HOME": str(runner_dirs.home_dir), "CLAUDE_CONFIG_DIR": str(runner_dirs.home_dir / ".claude")},
        allow_tools=allow_tools,
    )


def run_codex(runner_dirs, *, model_provider="codex"):
    return CodexHarness(timeout_seconds=5, model_provider=model_provider).run(
        prompt="prompt",
        schema=schema(),
        repo_dir=str(runner_dirs.repo_dir),
        model="gpt-test",
        env={"HOME": str(runner_dirs.home_dir), "CODEX_HOME": str(runner_dirs.home_dir / ".codex")},
    )


def option_values(cmd, option):
    return [cmd[index + 1] for index, part in enumerate(cmd[:-1]) if part == option]


# --------------------------------------------------------------------------
# Setting reader
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, False),
        ("", False),
        ("false", False),
        ("0", False),
        ("off", False),
        ("true", True),
        ("1", True),
        ("YES", True),
        ("on", True),
        ("maybe", True),
    ],
)
def test_web_tools_setting_defaults_off_and_fails_closed_on_unknown_values(monkeypatch, raw, expected):
    if raw is not None:
        monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", raw)

    assert scan_isolation.scan_web_tools_disabled() is expected


def test_web_tools_setting_reads_live_runtime_config_before_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "false")
    path = ensure_runtime_config_file(str(tmp_path))
    assert parse_env_text(path.read_text(encoding="utf-8"))["ENGINE_DISABLE_SCAN_WEB_TOOLS"] == "false"
    assert scan_isolation.scan_web_tools_disabled(str(tmp_path)) is False

    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "ENGINE_DISABLE_SCAN_WEB_TOOLS=false", "ENGINE_DISABLE_SCAN_WEB_TOOLS=true"
        )
    )
    assert scan_isolation.scan_web_tools_disabled(str(tmp_path)) is True

    monkeypatch.setenv("ENGINE_DATA_DIR", str(tmp_path))
    assert scan_isolation.scan_web_tools_disabled() is True


def test_runtime_config_sync_applies_explicit_environment_value(monkeypatch, tmp_path):
    ensure_runtime_config_file(str(tmp_path))
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")

    path = sync_runtime_config_file(str(tmp_path))

    assert parse_env_text(path.read_text(encoding="utf-8"))["ENGINE_DISABLE_SCAN_WEB_TOOLS"] == "true"


def _set_runtime_value(path, key, value):
    lines = [
        f"{key}={value}" if line.startswith(f"{key}=") else line
        for line in path.read_text(encoding="utf-8").splitlines()
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.mark.parametrize("stale_value", ["false", "0", "off", ""])
def test_restart_does_not_turn_web_tools_back_on(monkeypatch, tmp_path, caplog, stale_value):
    # Switched off live in Settings, while the container still carries the value it was created with.
    path = ensure_runtime_config_file(str(tmp_path))
    _set_runtime_value(path, "ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", stale_value)
    monkeypatch.setenv("ENGINE_RETRY_COUNT", "4")

    with caplog.at_level("WARNING"):
        sync_runtime_config_file(str(tmp_path))

    values = parse_env_text(path.read_text(encoding="utf-8"))
    assert values["ENGINE_DISABLE_SCAN_WEB_TOOLS"] == "true"
    assert scan_isolation.scan_web_tools_disabled(str(tmp_path)) is True
    # Other settings still follow explicit startup values.
    assert values["ENGINE_RETRY_COUNT"] == "4"
    assert "kept ENGINE_DISABLE_SCAN_WEB_TOOLS on" in caplog.text


def test_restart_keeps_web_tools_off_without_a_warning_when_values_agree(monkeypatch, tmp_path, caplog):
    path = ensure_runtime_config_file(str(tmp_path))
    _set_runtime_value(path, "ENGINE_DISABLE_SCAN_WEB_TOOLS", '"yes"')
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")

    with caplog.at_level("WARNING"):
        sync_runtime_config_file(str(tmp_path))

    assert parse_env_text(path.read_text(encoding="utf-8"))["ENGINE_DISABLE_SCAN_WEB_TOOLS"] == "yes"
    assert scan_isolation.scan_web_tools_disabled(str(tmp_path)) is True
    assert "kept ENGINE_DISABLE_SCAN_WEB_TOOLS" not in caplog.text


def test_startup_value_still_turns_web_tools_off_when_the_file_has_them_on(monkeypatch, tmp_path):
    path = ensure_runtime_config_file(str(tmp_path))
    _set_runtime_value(path, "ENGINE_DISABLE_SCAN_WEB_TOOLS", "false")
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")

    sync_runtime_config_file(str(tmp_path))

    assert parse_env_text(path.read_text(encoding="utf-8"))["ENGINE_DISABLE_SCAN_WEB_TOOLS"] == "true"


# --------------------------------------------------------------------------
# Claude Code
# --------------------------------------------------------------------------


def test_claude_scan_keeps_web_tools_by_default(monkeypatch, runner_dirs, captured_runner):
    monkeypatch.setattr(harnesses, "_run_process", claude_process(captured_runner))

    assert run_claude(runner_dirs).payload == STUB

    inner = captured_runner["inner"][0]
    assert inner[inner.index("--dangerously-skip-permissions") :][:3] == [
        "--dangerously-skip-permissions",
        "--tools",
        "default",
    ]
    assert "--disallowedTools" not in inner
    assert "--strict-mcp-config" not in inner


def test_claude_scan_removes_web_tools_when_switched_off(monkeypatch, runner_dirs, captured_runner):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    monkeypatch.setattr(harnesses, "_run_process", claude_process(captured_runner))

    run_claude(runner_dirs)

    inner = captured_runner["inner"][0]
    assert "--dangerously-skip-permissions" in inner
    assert option_values(inner, "--tools") == ["default"]
    assert option_values(inner, "--disallowedTools") == ["WebFetch,WebSearch"]
    assert "--strict-mcp-config" in inner
    # The wrapped runner command carries the same flags.
    outer = captured_runner["processes"][0]
    assert outer[:2] == ["docker", "run"]
    assert "WebFetch,WebSearch" in outer


def test_claude_tool_free_generation_is_unchanged_by_the_switch(monkeypatch, runner_dirs, captured_runner):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    monkeypatch.setattr(harnesses, "_run_process", claude_process(captured_runner))

    run_claude(runner_dirs, allow_tools=False)

    assert captured_runner["inner"] == []
    cmd = captured_runner["processes"][0]
    assert option_values(cmd, "--tools") == [""]
    assert "--disallowedTools" not in cmd
    assert "--dangerously-skip-permissions" not in cmd


# --------------------------------------------------------------------------
# Codex
# --------------------------------------------------------------------------


def test_codex_scan_keeps_search_by_default(monkeypatch, runner_dirs, captured_runner):
    monkeypatch.setattr(harnesses, "_run_process", codex_process(captured_runner))

    run_codex(runner_dirs)

    inner = captured_runner["inner"][0]
    assert inner[:3] == ["codex", "--search", "exec"]
    assert 'web_search="disabled"' not in inner
    assert "--disable" not in inner


@pytest.mark.parametrize("provider", ["codex", "openrouter", "deepseek"])
def test_codex_scan_removes_web_tools_when_switched_off(monkeypatch, runner_dirs, captured_runner, provider):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    monkeypatch.setenv("OPENROUTER_API_KEY", "placeholder")
    monkeypatch.setattr(harnesses, "_run_process", codex_process(captured_runner))

    run_codex(runner_dirs, model_provider=provider)

    inner = captured_runner["inner"][0]
    assert "--search" not in inner
    assert "--dangerously-bypass-approvals-and-sandbox" in inner
    assert 'web_search="disabled"' in option_values(inner, "-c")
    disabled = option_values(inner, "--disable")
    assert set(CODEX_WEB_FEATURES) <= set(disabled)
    # Scans keep the execution surfaces they need to inspect the workspace.
    assert not {"shell_tool", "unified_exec", "multi_agent"} & set(disabled)


def test_codex_web_tool_features_are_derived_from_the_tool_free_list():
    args = scan_isolation.codex_web_tool_disable_args(harnesses.TOOL_FREE_CODEX_DISABLED_FEATURES)

    disabled = option_values(args, "--disable")
    assert set(disabled) == set(harnesses.TOOL_FREE_CODEX_DISABLED_FEATURES) - {
        "shell_tool",
        "unified_exec",
        "multi_agent",
    }
    assert set(disabled) == set(CODEX_WEB_FEATURES)


def test_codex_resume_keeps_web_tools_removed(monkeypatch, runner_dirs, captured_runner, tmp_path):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    output_path = runner_dirs.home_dir / "resume-output.json"

    def fake(cmd, prompt, cwd, timeout, env=None):
        output_path.write_text(json.dumps(STUB), encoding="utf-8")
        return SimpleNamespace(stdout="", stderr="", returncode=0)

    monkeypatch.setattr(harnesses, "_run_process", fake)

    CodexHarness(timeout_seconds=5, model_provider="codex")._resume_for_json(
        session_id="session-1",
        schema=schema(),
        schema_path=str(runner_dirs.home_dir / "schema.json"),
        output_path=str(output_path),
        repo_dir=str(runner_dirs.repo_dir),
        model="gpt-test",
        thinking_effort=None,
        env={"HOME": str(runner_dirs.home_dir), "CODEX_HOME": str(runner_dirs.home_dir / ".codex")},
    )

    inner = captured_runner["inner"][0]
    assert inner[:3] == ["codex", "exec", "resume"]
    assert "--search" not in inner
    assert 'web_search="disabled"' in option_values(inner, "-c")
    assert set(CODEX_WEB_FEATURES) <= set(option_values(inner, "--disable"))


def test_codex_tool_free_generation_command_is_unchanged_by_the_switch(monkeypatch):
    arguments = {
        "repo_dir": "/tmp/work",
        "model": "gpt-test",
        "schema_path": "/tmp/schema.json",
        "output_path": "/tmp/out.json",
        "model_provider": "codex",
        "thinking_effort": None,
        "allow_tools": False,
    }
    baseline = codex_exec_command(**arguments)
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")

    assert codex_exec_command(**arguments) == baseline


def test_codex_exec_command_explicit_override_wins(monkeypatch):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    arguments = {
        "repo_dir": "/tmp/work",
        "model": "gpt-test",
        "schema_path": "/tmp/schema.json",
        "output_path": "/tmp/out.json",
        "model_provider": "codex",
        "thinking_effort": None,
        "allow_tools": True,
    }

    assert codex_exec_command(**arguments, disable_web_tools=False)[:2] == ["codex", "--search"]
    assert "--search" not in codex_exec_command(**arguments)


# --------------------------------------------------------------------------
# Fail closed for harnesses without a verified web-tool switch
# --------------------------------------------------------------------------


def test_cursor_refuses_to_start_while_web_tools_are_switched_off(monkeypatch, runner_dirs):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    started = []
    monkeypatch.setattr(harnesses, "_run_process", lambda *args, **kwargs: started.append(args))

    with pytest.raises(HarnessError) as exc_info:
        CursorHarness(timeout_seconds=5).run(
            prompt="prompt",
            schema=schema(),
            repo_dir=str(runner_dirs.repo_dir),
            model="cursor-test",
            env={"HOME": str(runner_dirs.home_dir), "CURSOR_AGENT_BIN": "/usr/local/bin/cursor-agent"},
        )

    assert exc_info.value.code == "configuration_error"
    assert exc_info.value.retryable is False
    assert "cursor" in exc_info.value.public_message
    assert "Claude Code or Codex" in exc_info.value.public_message
    assert started == []


def test_grok_build_scan_refuses_while_web_tools_are_switched_off(monkeypatch, runner_dirs):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    started = []
    monkeypatch.setattr(harnesses, "_run_process", lambda *args, **kwargs: started.append(args))

    with pytest.raises(HarnessError) as exc_info:
        GrokBuildHarness(timeout_seconds=5).run(
            prompt="prompt",
            schema=schema(),
            repo_dir=str(runner_dirs.repo_dir),
            model="grok-test",
            env={"HOME": str(runner_dirs.home_dir)},
        )

    assert exc_info.value.code == "configuration_error"
    assert "grok-build" in exc_info.value.public_message
    assert started == []
    assert not list(runner_dirs.home_dir.glob(".open-kritt-grok-prompt.*"))


def test_grok_build_tool_free_generation_still_runs_with_the_switch_on(monkeypatch, runner_dirs):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    captured = {}

    def fake(cmd, prompt, cwd, timeout, env=None):
        captured["cmd"] = cmd
        return SimpleNamespace(stdout=json.dumps({"structuredOutput": STUB}), stderr="", returncode=0)

    monkeypatch.setattr(harnesses, "_run_process", fake)

    result = GrokBuildHarness(timeout_seconds=5).run(
        prompt="prompt",
        schema=schema(),
        repo_dir=str(runner_dirs.repo_dir),
        model="grok-test",
        env={"HOME": str(runner_dirs.home_dir)},
        allow_tools=False,
    )

    assert result.payload == STUB
    assert option_values(captured["cmd"], "--tools") == [""]


@pytest.mark.parametrize(
    "cmd",
    [
        ["claude", "-p", "--dangerously-skip-permissions", "--tools", "default"],
        ["claude", "-p", "--tools", "default", "--disallowedTools", "WebFetch", "--strict-mcp-config"],
        ["claude", "-p", "--disallowedTools", "WebFetch,WebSearch"],
        ["codex", "--search", "exec", "-c", 'web_search="disabled"', "--disable", "browser_use"],
        ["codex", "exec", "--dangerously-bypass-approvals-and-sandbox"],
        ["codex", "exec", "-c", 'web_search="disabled"'],
        ["/usr/local/bin/cursor-agent", "-p"],
        ["/usr/local/bin/grok", "--disable-web-search"],
        ["some-new-agent", "--run"],
    ],
)
def test_docker_wrapper_refuses_runner_commands_that_keep_web_tools(monkeypatch, runner_dirs, cmd):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")

    with pytest.raises(HarnessError) as exc_info:
        harnesses._scan_docker_command(cmd, str(runner_dirs.repo_dir), {"HOME": str(runner_dirs.home_dir)})

    assert exc_info.value.code == "configuration_error"


def test_docker_wrapper_accepts_verified_commands_and_ignores_commands_when_switch_is_off(monkeypatch, runner_dirs):
    env = {"HOME": str(runner_dirs.home_dir)}
    repo = str(runner_dirs.repo_dir)
    unverified = ["/usr/local/bin/cursor-agent", "-p"]
    assert harnesses._scan_docker_command(unverified, repo, env)[:2] == ["docker", "run"]

    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    claude = ["claude", "-p", "--tools", "default", *scan_isolation.CLAUDE_WEB_TOOL_DISABLE_ARGS]
    codex = [
        "codex",
        "exec",
        "--dangerously-bypass-approvals-and-sandbox",
        *scan_isolation.codex_web_tool_disable_args(harnesses.TOOL_FREE_CODEX_DISABLED_FEATURES),
    ]
    assert harnesses._scan_docker_command(claude, repo, env)[-len(claude) :] == claude
    assert harnesses._scan_docker_command(codex, repo, env)[-len(codex) :] == codex


# --------------------------------------------------------------------------
# Egress proxy mode
# --------------------------------------------------------------------------


def test_open_egress_mode_leaves_runner_command_unchanged(runner_dirs):
    cmd = harnesses._scan_docker_command(
        ["codex", "exec"], str(runner_dirs.repo_dir), {"HOME": str(runner_dirs.home_dir)}
    )

    assert not any("PROXY" in part.upper() for part in cmd)
    assert scan_isolation.SCAN_EGRESS_LABEL not in cmd


def test_proxy_egress_mode_routes_runner_through_proxy(monkeypatch, runner_dirs):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")

    cmd = harnesses._scan_docker_command(
        ["codex", "exec"], str(runner_dirs.repo_dir), {"HOME": str(runner_dirs.home_dir)}
    )

    image_index = cmd.index("runner-image")
    env_values = option_values(cmd[:image_index], "--env")
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        assert f"{key}={PROXY_URL}" in env_values
    assert "NO_PROXY=" in env_values
    assert "no_proxy=" in env_values
    assert scan_isolation.SCAN_EGRESS_LABEL in option_values(cmd[:image_index], "--label")
    assert cmd[image_index + 1 :] == ["codex", "exec"]


def control_recorder(responses=None):
    calls = []
    responses = responses or {}

    def run(cmd):
        calls.append(list(cmd))
        for key, value in responses.items():
            if key in " ".join(cmd):
                return subprocess.CompletedProcess(cmd, value[0], "", value[1])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    return calls, run


RUNNER = ["docker", "run", "--name", "open-kritt-scan-job", "--network", "open-kritt-scan-job-net", "img", "codex"]


def test_open_mode_network_lifecycle_is_unchanged(monkeypatch):
    calls, run = control_recorder()
    monkeypatch.setattr(harnesses, "_docker_control_run", run)

    harnesses._prepare_docker_sandbox(RUNNER)
    harnesses._cleanup_docker_run_container(RUNNER)

    assert calls == [
        ["docker", "network", "create", "--label", "open-kritt.scan-sandbox=1", "open-kritt-scan-job-net"],
        ["docker", "rm", "-f", "open-kritt-scan-job"],
        ["docker", "network", "rm", "open-kritt-scan-job-net"],
    ]


def test_proxy_mode_creates_internal_network_and_attaches_proxy(monkeypatch):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    calls, run = control_recorder()
    monkeypatch.setattr(harnesses, "_docker_control_run", run)

    harnesses._prepare_docker_sandbox(RUNNER)
    harnesses._cleanup_docker_run_container(RUNNER)

    assert calls == [
        [
            "docker",
            "network",
            "create",
            "--internal",
            "--label",
            "open-kritt.scan-egress=proxy",
            "--label",
            "open-kritt.scan-sandbox=1",
            "open-kritt-scan-job-net",
        ],
        [
            "docker",
            "network",
            "connect",
            "--alias",
            "open-kritt-egress-proxy",
            "open-kritt-scan-job-net",
            "open-kritt-egress-proxy",
        ],
        ["docker", "rm", "-f", "open-kritt-scan-job"],
        ["docker", "network", "disconnect", "-f", "open-kritt-scan-job-net", "open-kritt-egress-proxy"],
        ["docker", "network", "rm", "open-kritt-scan-job-net"],
    ]


def test_proxy_mode_uses_configured_container_and_url_host_alias(monkeypatch, runner_dirs):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "Proxy")
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_PROXY_CONTAINER", "custom-egress")
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_PROXY_URL", "http://Egress.Internal.:8888/")
    calls, run = control_recorder()
    monkeypatch.setattr(harnesses, "_docker_control_run", run)

    harnesses._prepare_docker_sandbox(RUNNER)
    cmd = harnesses._scan_docker_command(
        ["codex", "exec"], str(runner_dirs.repo_dir), {"HOME": str(runner_dirs.home_dir)}
    )

    assert calls[1] == [
        "docker",
        "network",
        "connect",
        "--alias",
        "egress.internal",
        "open-kritt-scan-job-net",
        "custom-egress",
    ]
    assert "HTTPS_PROXY=http://egress.internal:8888" in cmd


def test_proxy_mode_fails_closed_when_proxy_cannot_be_attached(monkeypatch):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    calls, run = control_recorder({"network connect": (1, "No such container")})
    monkeypatch.setattr(harnesses, "_docker_control_run", run)

    with pytest.raises(HarnessError) as exc_info:
        harnesses._prepare_docker_sandbox(RUNNER)

    assert exc_info.value.code == "configuration_error"
    assert exc_info.value.retryable is False
    assert "egress-proxy" in exc_info.value.public_message
    assert calls[-1] == ["docker", "network", "rm", "open-kritt-scan-job-net"]


def test_proxy_mode_subnet_fallback_is_also_internal(monkeypatch):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    calls = []

    def run(cmd):
        calls.append(list(cmd))
        if cmd[1:3] == ["network", "create"] and "--subnet" not in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", "all predefined address pools have been fully subnetted")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(harnesses, "_docker_control_run", run)

    harnesses._prepare_docker_sandbox(RUNNER)

    fallback = calls[1]
    assert "--subnet" in fallback
    assert "--internal" in fallback
    assert calls[2][:3] == ["docker", "network", "connect"]


def test_proxy_mode_never_starts_runner_when_attach_fails(monkeypatch):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    calls, run = control_recorder({"network connect": (1, "No such container")})
    monkeypatch.setattr(harnesses, "_docker_control_run", run)
    runner_started = []
    monkeypatch.setattr(harnesses.subprocess, "run", lambda *args, **kwargs: runner_started.append(args))

    with pytest.raises(HarnessError) as exc_info:
        harnesses._run_process(RUNNER, "prompt", "/tmp", 5, env={})

    assert exc_info.value.code == "configuration_error"
    assert runner_started == []
    assert ["docker", "network", "rm", "open-kritt-scan-job-net"] in calls


@pytest.mark.parametrize(
    ("variable", "value", "secret"),
    [
        ("ENGINE_SCAN_EGRESS_MODE", "strict", None),
        ("ENGINE_SCAN_EGRESS_PROXY_URL", "http://operator:hunter2@open-kritt-egress-proxy:3128", "hunter2"),
        ("ENGINE_SCAN_EGRESS_PROXY_URL", "https://open-kritt-egress-proxy:3128", None),
        ("ENGINE_SCAN_EGRESS_PROXY_URL", "http://10.0.0.2:3128", None),
        ("ENGINE_SCAN_EGRESS_PROXY_URL", "http://open-kritt-egress-proxy", None),
        ("ENGINE_SCAN_EGRESS_PROXY_URL", "http://open-kritt-egress-proxy:3128/path?token=x", "token=x"),
        ("ENGINE_SCAN_EGRESS_PROXY_CONTAINER", "bad name;rm", None),
    ],
)
def test_invalid_egress_configuration_fails_closed_without_echoing_secrets(
    monkeypatch, runner_dirs, variable, value, secret
):
    if variable != "ENGINE_SCAN_EGRESS_MODE":
        monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    monkeypatch.setenv(variable, value)

    with pytest.raises(HarnessError) as exc_info:
        harnesses._scan_docker_command(
            ["codex", "exec"], str(runner_dirs.repo_dir), {"HOME": str(runner_dirs.home_dir)}
        )

    assert exc_info.value.code == "configuration_error"
    if secret:
        assert secret not in str(exc_info.value)
        assert secret not in exc_info.value.public_message
        assert secret not in json.dumps(scan_isolation.scan_isolation_profile())


def test_stale_cleanup_detaches_proxy_before_removing_networks(monkeypatch):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    calls = []

    def run(cmd):
        calls.append(list(cmd))
        if "ps" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "runner-id\n", "")
        if cmd[1:3] == ["network", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "net-a\nnet-b\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(harnesses.shutil, "which", lambda _name: "/usr/bin/docker")
    monkeypatch.setattr(harnesses, "_docker_control_run", run)

    harnesses.cleanup_stale_scan_sandboxes()

    for network in ("net-a", "net-b"):
        disconnect = ["/usr/bin/docker", "network", "disconnect", "-f", network, "open-kritt-egress-proxy"]
        remove = ["/usr/bin/docker", "network", "rm", network]
        assert calls.index(disconnect) < calls.index(remove)


def test_stale_cleanup_in_open_mode_only_detaches_after_a_failed_removal(monkeypatch):
    calls = []

    def run(cmd):
        calls.append(list(cmd))
        if "ps" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[1:3] == ["network", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, "plain-net\nstale-proxy-net\n", "")
        if cmd[1:3] == ["network", "rm"] and cmd[3] == "stale-proxy-net" and not any("disconnect" in c for c in calls):
            return subprocess.CompletedProcess(cmd, 1, "", "network has active endpoints")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(harnesses.shutil, "which", lambda _name: "/usr/bin/docker")
    monkeypatch.setattr(harnesses, "_docker_control_run", run)

    harnesses.cleanup_stale_scan_sandboxes()

    assert ["/usr/bin/docker", "network", "disconnect", "-f", "plain-net", "open-kritt-egress-proxy"] not in calls
    assert calls[-3:] == [
        ["/usr/bin/docker", "network", "rm", "stale-proxy-net"],
        ["/usr/bin/docker", "network", "disconnect", "-f", "stale-proxy-net", "open-kritt-egress-proxy"],
        ["/usr/bin/docker", "network", "rm", "stale-proxy-net"],
    ]


# --------------------------------------------------------------------------
# Per-provider egress policies
# --------------------------------------------------------------------------

PROVIDER_PROXIES = "codex=open-kritt-egress-proxy-codex, claude=open-kritt-egress-proxy-claude"


def runner_with_policy(policy):
    return [
        "docker",
        "run",
        "--name",
        "open-kritt-scan-job",
        "--network",
        "open-kritt-scan-job-net",
        "--label",
        scan_isolation.SCAN_EGRESS_LABEL,
        "--label",
        f"open-kritt.egress-policy={policy}",
        "img",
        "codex",
    ]


@pytest.mark.parametrize(
    ("policy", "container"),
    [
        ("codex", "open-kritt-egress-proxy-codex"),
        ("claude", "open-kritt-egress-proxy-claude"),
        ("openrouter", "open-kritt-egress-proxy"),
        ("default", "open-kritt-egress-proxy"),
    ],
)
def test_provider_policy_attaches_only_that_providers_proxy(monkeypatch, policy, container):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_PROVIDER_PROXIES", PROVIDER_PROXIES)
    calls, run = control_recorder()
    monkeypatch.setattr(harnesses, "_docker_control_run", run)

    harnesses._prepare_docker_sandbox(runner_with_policy(policy))

    connects = [call for call in calls if call[1:3] == ["network", "connect"]]
    assert connects == [
        ["docker", "network", "connect", "--alias", "open-kritt-egress-proxy", "open-kritt-scan-job-net", container]
    ]


def test_cleanup_detaches_every_configured_proxy(monkeypatch):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_PROVIDER_PROXIES", PROVIDER_PROXIES)
    calls, run = control_recorder()
    monkeypatch.setattr(harnesses, "_docker_control_run", run)

    harnesses._cleanup_docker_run_container(runner_with_policy("codex"))

    assert calls == [
        ["docker", "rm", "-f", "open-kritt-scan-job"],
        ["docker", "network", "disconnect", "-f", "open-kritt-scan-job-net", "open-kritt-egress-proxy"],
        ["docker", "network", "disconnect", "-f", "open-kritt-scan-job-net", "open-kritt-egress-proxy-claude"],
        ["docker", "network", "disconnect", "-f", "open-kritt-scan-job-net", "open-kritt-egress-proxy-codex"],
        ["docker", "network", "rm", "open-kritt-scan-job-net"],
    ]


def test_missing_provider_proxy_fails_closed(monkeypatch):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_PROVIDER_PROXIES", PROVIDER_PROXIES)
    calls, run = control_recorder({"open-kritt-egress-proxy-codex": (1, "No such container")})
    monkeypatch.setattr(harnesses, "_docker_control_run", run)

    with pytest.raises(HarnessError) as exc_info:
        harnesses._prepare_docker_sandbox(runner_with_policy("codex"))

    assert exc_info.value.code == "configuration_error"
    assert "open-kritt-egress-proxy-codex" in exc_info.value.public_message
    assert calls[-1] == ["docker", "network", "rm", "open-kritt-scan-job-net"]
    assert not any(call[-1] == "open-kritt-egress-proxy" for call in calls if call[1:3] == ["network", "connect"])


@pytest.mark.parametrize(("provider", "policy"), [("codex", "codex"), ("openrouter", "openrouter")])
def test_codex_runner_carries_its_providers_policy(monkeypatch, runner_dirs, captured_runner, provider, policy):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_PROVIDER_PROXIES", PROVIDER_PROXIES)
    monkeypatch.setenv("OPENROUTER_API_KEY", "placeholder")
    monkeypatch.setattr(harnesses, "_run_process", codex_process(captured_runner))

    run_codex(runner_dirs, model_provider=provider)

    outer = captured_runner["outer"][0]
    assert f"open-kritt.egress-policy={policy}" in option_values(outer, "--label")
    assert f"HTTPS_PROXY={PROXY_URL}" in option_values(outer, "--env")


def test_claude_runner_carries_the_claude_policy(monkeypatch, runner_dirs, captured_runner):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_PROVIDER_PROXIES", PROVIDER_PROXIES)
    monkeypatch.setattr(harnesses, "_run_process", claude_process(captured_runner))

    run_claude(runner_dirs)

    outer = captured_runner["outer"][0]
    assert "open-kritt.egress-policy=claude" in option_values(outer, "--label")


def test_egress_policy_names():
    assert harnesses.codex_egress_policy("codex") == "codex"
    assert harnesses.codex_egress_policy("OpenRouter") == "openrouter"
    assert harnesses.codex_egress_policy(None, "openrouter") == "openrouter"
    assert harnesses.codex_egress_policy(None) == "codex"
    assert harnesses.claude_egress_policy("openrouter", "openrouter") == "openrouter"
    assert harnesses.claude_egress_policy(None, "claude") == "claude"
    assert harnesses.claude_egress_policy(None, None) == "claude"
    assert scan_isolation.normalize_egress_policy("bad name;") == "default"


@pytest.mark.parametrize(
    "value",
    [
        "codex",
        "codex=bad name",
        "=open-kritt-egress-proxy-codex",
        "default=open-kritt-egress-proxy-codex",
        "codex=a,codex=b",
    ],
)
def test_invalid_provider_proxy_mapping_fails_closed(monkeypatch, runner_dirs, value):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_PROVIDER_PROXIES", value)

    with pytest.raises(HarnessError) as exc_info:
        harnesses._scan_docker_command(
            ["codex", "exec"], str(runner_dirs.repo_dir), {"HOME": str(runner_dirs.home_dir)}, egress_policy="codex"
        )

    assert exc_info.value.code == "configuration_error"
    assert scan_isolation.scan_isolation_profile()["egress_mode"] == "invalid"


def test_isolation_profile_lists_provider_proxies(monkeypatch):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_PROVIDER_PROXIES", PROVIDER_PROXIES)

    assert scan_isolation.scan_isolation_profile()["egress_proxy"] == {
        "container": "open-kritt-egress-proxy",
        "url": PROXY_URL,
        "provider_containers": {
            "claude": "open-kritt-egress-proxy-claude",
            "codex": "open-kritt-egress-proxy-codex",
        },
    }


# --------------------------------------------------------------------------
# Audit profile
# --------------------------------------------------------------------------


def test_isolation_profile_defaults():
    assert scan_isolation.scan_isolation_profile() == {
        "web_tools": "enabled",
        "egress_mode": "open",
        "egress_proxy": None,
    }


def test_isolation_profile_reports_both_controls(monkeypatch, tmp_path):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")

    assert scan_isolation.scan_isolation_profile(str(tmp_path)) == {
        "web_tools": "disabled",
        "egress_mode": "proxy",
        "egress_proxy": {"container": "open-kritt-egress-proxy", "url": PROXY_URL},
    }


def test_isolation_profile_reports_invalid_configuration_without_credentials(monkeypatch):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_PROXY_URL", "http://operator:hunter2@egress.internal:3128/?key=abc")

    profile = scan_isolation.scan_isolation_profile()

    assert profile["egress_mode"] == "invalid"
    assert profile["egress_proxy"] == {"container": "open-kritt-egress-proxy", "url": "http://egress.internal:3128"}
    assert "hunter2" not in json.dumps(profile)
    assert "abc" not in json.dumps(profile)
