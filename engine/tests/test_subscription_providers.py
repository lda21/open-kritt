"""Google (Gemini CLI) and Cursor subscription logins.

No real account is used: the harnesses run against fake ``gemini`` /
``cursor-agent`` executables (a Python test double) that record their
arguments and answer like the real CLIs do for success, usage limits, safety
blocks, login failures and malformed output.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from open_kritt_engine import account_pool, harnesses, scan_isolation, subscription_providers, workspace
from open_kritt_engine.account_pool import AccountRequirement
from open_kritt_engine.config import EngineConfig
from open_kritt_engine.gemini_harness import GeminiHarness, gemini_command
from open_kritt_engine.harnesses import CursorHarness, HarnessError, harness_failure_retry_count, harness_for
from open_kritt_engine.model_catalog import ModelCatalogRefresher
from open_kritt_engine.prompting import native_agent_skills_prompt
from open_kritt_engine.provider_credentials import job_environment
from open_kritt_engine.schema import EXTRACTOR_HELPER_FIELD, output_schema

POOL = account_pool.POOL
STUB = {EXTRACTOR_HELPER_FIELD: True, "stub": True, "stub_explanation": "No matching records.", "results": []}
ENV_NAMES = (
    "ENGINE_DATA_DIR",
    "ENGINE_RUNTIME_CONFIG_PATH",
    "ENGINE_DISABLE_SCAN_WEB_TOOLS",
    "ENGINE_SCAN_EGRESS_MODE",
    "ENGINE_SCAN_EGRESS_PROXY_CONTAINER",
    "ENGINE_SCAN_EGRESS_PROXY_URL",
    "ENGINE_SCAN_EGRESS_PROVIDER_PROXIES",
    "ENGINE_GEMINI_HOME",
    "ENGINE_CURSOR_HOME",
    "ENGINE_GEMINI_DISABLED_HOMES",
    "ENGINE_CURSOR_DISABLED_HOMES",
    "ENGINE_GEMINI_MODELS",
    "ENGINE_CURSOR_MODELS",
    "ENGINE_CURSOR_CREDENTIAL_FILES",
    "EXECUTOR_VIEW_URL",
)

FAKE_CLI = r"""#!{python}
import json, os, sys
from pathlib import Path

record = Path(os.environ["FAKE_CLI_RECORD"])
prompt = sys.stdin.read()
record.write_text(json.dumps({{"argv": sys.argv, "stdin": prompt, "env": dict(os.environ)}}))
mode = os.environ.get("FAKE_CLI_MODE", "ok")
payload = json.loads(os.environ.get("FAKE_CLI_PAYLOAD", "{{}}"))
gemini = Path(sys.argv[0]).name == "gemini"

def gemini_error(message, code=1):
    print(json.dumps({{"session_id": "s", "error": {{"type": "Error", "message": message, "code": code}}}}, indent=2))
    sys.exit(code)

if mode == "ok":
    if gemini:
        print(json.dumps({{
            "session_id": "s",
            "response": "Here you go:\n```json\n" + json.dumps(payload) + "\n```",
            "stats": {{"models": {{"gemini-2.5-pro": {{"tokens": {{
                "input": 90, "prompt": 100, "candidates": 20, "total": 150, "cached": 10, "thoughts": 30, "tool": 0
            }}}}}}}},
        }}, indent=2))
    else:
        print(json.dumps({{"type": "result", "subtype": "success", "is_error": False, "result": json.dumps(payload)}}))
elif mode == "quota":
    if gemini:
        gemini_error("You have exhausted your daily quota on this model. Your quota will reset after 2h30m0s.")
    print("Error: You've hit your usage limit for this billing cycle.", file=sys.stderr)
    sys.exit(1)
elif mode == "safety":
    if gemini:
        gemini_error("Model stream ended due to safety settings (SAFETY) with empty response text.")
    print("flagged for possible cybersecurity risk", file=sys.stderr)
    sys.exit(1)
elif mode == "auth":
    if gemini:
        print("Manual authorization is required but the current session is non-interactive.", file=sys.stderr)
        sys.exit(41)
    print("Error: Authentication required. Please run 'cursor-agent login' first.", file=sys.stderr)
    sys.exit(1)
elif mode == "garbage":
    if gemini:
        print(json.dumps({{"session_id": "s", "response": "I looked around but have no JSON for you."}}))
    else:
        print(json.dumps({{"type": "result", "result": "no json here"}}))
elif mode == "unknown":
    print("something odd happened", file=sys.stderr)
    sys.exit(3)
"""


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    POOL.reset()
    monkeypatch.setattr(POOL, "_data_dir", None)
    yield
    POOL.reset()


def schema():
    return output_schema('{"thing":"string"}', multi_output=False)


@pytest.fixture
def fake_cli(tmp_path, monkeypatch):
    """Fake gemini/cursor-agent executables run directly instead of inside Docker."""

    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir()
    script = FAKE_CLI.format(python=sys.executable)
    for name in ("gemini", "cursor-agent"):
        path = bin_dir / name
        path.write_text(script, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    record = tmp_path / "fake-cli-record.json"
    monkeypatch.setenv("FAKE_CLI_RECORD", str(record))
    monkeypatch.setenv("FAKE_CLI_PAYLOAD", json.dumps(STUB))
    built = []

    def unwrapped(cmd, repo_dir, env, **kwargs):
        # Keep every check the real wrapper makes (web-tool gate, egress settings),
        # then run the inner command so the fake CLI answers.
        scan_isolation.enforce_scan_runner_web_tools(cmd)
        scan_isolation.scan_runner_egress_docker_args(kwargs.get("egress_policy"))
        built.append({"cmd": list(cmd), **kwargs})
        return [str(bin_dir / Path(cmd[0]).name), *cmd[1:]]

    monkeypatch.setattr(harnesses, "_scan_docker_command", unwrapped)
    import open_kritt_engine.gemini_harness as gemini_module

    monkeypatch.setattr(gemini_module, "_scan_docker_command", unwrapped)

    def run_env(**extra):
        env = {"PATH": os.environ["PATH"], **extra}
        for key in ("FAKE_CLI_RECORD", "FAKE_CLI_PAYLOAD", "FAKE_CLI_MODE"):
            if key in os.environ:
                env[key] = os.environ[key]
        return env

    return SimpleNamespace(
        record=lambda: json.loads(record.read_text()), built=built, env=run_env, set_mode=_mode(monkeypatch)
    )


def _mode(monkeypatch):
    def set_mode(mode):
        monkeypatch.setenv("FAKE_CLI_MODE", mode)

    return set_mode


def gemini_job_home(tmp_path, *, credentials=True) -> Path:
    login = tmp_path / "logins" / "gemini-a"
    (login / ".gemini").mkdir(parents=True)
    if credentials:
        (login / ".gemini" / "oauth_creds.json").write_text(json.dumps({"refresh_token": "rt-secret"}))
        (login / ".gemini" / "google_accounts.json").write_text(json.dumps({"active": "a@example.com", "old": []}))
    (login / ".gemini" / "history.json").write_text("{}")
    home = tmp_path / "job" / "home"
    home.mkdir(parents=True)
    subscription_providers.prepare_job_home("gemini", login, home)
    return home


def cursor_job_home(tmp_path, *, credentials=True) -> Path:
    login = tmp_path / "logins" / "cursor-a"
    (login / ".config" / "cursor").mkdir(parents=True)
    (login / ".cursor").mkdir(parents=True)
    if credentials:
        (login / ".config" / "cursor" / "auth.json").write_text(json.dumps({"accessToken": "cursor-secret"}))
    (login / ".cursor" / "cli-config.json").write_text(
        json.dumps({"authInfo": {"email": "c@example.com"}, "permissions": {"allow": ["Write(**)"], "deny": []}})
    )
    (login / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {"x": {"command": "x"}}}))
    home = tmp_path / "job" / "home"
    home.mkdir(parents=True)
    subscription_providers.prepare_job_home("cursor", login, home)
    return home


def run_gemini(fake_cli, tmp_path, home, *, mode="ok", model="gemini-2.5-pro"):
    fake_cli.set_mode(mode)
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    return GeminiHarness(timeout_seconds=30, model_provider="gemini").run(
        prompt="scan this <prompt>",
        schema=schema(),
        repo_dir=str(repo),
        model=model,
        env=fake_cli.env(HOME=str(home), GEMINI_CLI_BIN="gemini"),
    )


def run_cursor(fake_cli, tmp_path, home, *, mode="ok", extra_env=None):
    fake_cli.set_mode(mode)
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    return CursorHarness(timeout_seconds=30, model_provider="cursor").run(
        prompt="scan this <prompt>",
        schema=schema(),
        repo_dir=str(repo),
        model="auto",
        env=fake_cli.env(HOME=str(home), CURSOR_AGENT_BIN="cursor-agent", **(extra_env or {})),
    )


# --------------------------------------------------------------------------
# Gemini harness
# --------------------------------------------------------------------------


def test_gemini_harness_runs_headless_read_only_and_parses_output(fake_cli, tmp_path):
    home = gemini_job_home(tmp_path)

    result = run_gemini(fake_cli, tmp_path, home)

    assert result.payload["results"] == []
    assert result.usage["input_tokens"] == 100
    assert result.usage["output_tokens"] == 20
    assert result.usage["cached_input_tokens"] == 10
    assert result.usage["reasoning_output_tokens"] == 30
    assert result.usage["total_tokens"] == 150
    assert result.usage["model_provider"] == "gemini"
    seen = fake_cli.record()
    argv = seen["argv"]
    assert seen["stdin"] == "scan this <prompt>"
    assert argv[argv.index("--model") + 1] == "gemini-2.5-pro"
    assert argv[argv.index("--output-format") + 1] == "json"
    assert argv[argv.index("--approval-mode") + 1] == "default"
    assert argv[argv.index("--admin-policy") + 1] == str(home / ".open-kritt" / "gemini-scan-policy.toml")
    for forbidden in ("--yolo", "-y", "--skip-trust", "--allowed-tools", "--extensions", "--policy"):
        assert forbidden not in argv
    # The prompt and the credentials never appear on the command line.
    assert "scan this" not in " ".join(argv)
    assert "rt-secret" not in " ".join(argv)
    built = fake_cli.built[-1]
    assert built["egress_policy"] == "gemini"
    assert built["workspace_readonly"] is True
    assert built["extra_container_env"]["GEMINI_RESTRICTED_MODE"] == "true"
    assert built["extra_container_env"]["GEMINI_TELEMETRY_ENABLED"] == "false"
    assert not any("KEY" in key or "TOKEN" in key for key in built["extra_container_env"])


def test_gemini_job_home_holds_only_login_files_and_locked_down_config(tmp_path):
    home = gemini_job_home(tmp_path)

    assert (home / ".gemini" / "oauth_creds.json").exists()
    assert (home / ".gemini" / "google_accounts.json").exists()
    assert not (home / ".gemini" / "history.json").exists()
    assert stat.S_IMODE((home / ".gemini" / "oauth_creds.json").stat().st_mode) == 0o600
    settings = json.loads((home / ".gemini" / "settings.json").read_text())
    assert settings["security"]["auth"]["enforcedType"] == "oauth-personal"
    assert settings["security"]["folderTrust"]["enabled"] is False
    assert settings["telemetry"]["enabled"] is False
    assert settings["privacy"]["usageStatisticsEnabled"] is False
    assert settings["admin"]["mcp"]["enabled"] is False
    assert settings["admin"]["extensions"]["enabled"] is False
    assert settings["mcpServers"] == {}
    assert set(settings["tools"]["core"]) == set(scan_isolation.GEMINI_READ_ONLY_TOOLS)
    policy = (home / ".open-kritt" / "gemini-scan-policy.toml").read_text()
    assert policy == scan_isolation.GEMINI_SCAN_ADMIN_POLICY


def test_gemini_admin_policy_allows_only_read_only_tools():
    policy = scan_isolation.GEMINI_SCAN_ADMIN_POLICY
    allow_line = next(line for line in policy.splitlines() if line.startswith("toolName = ["))
    for tool in ("run_shell_command", "write_file", "replace", "web_fetch", "google_web_search", "save_memory"):
        assert tool not in policy
    assert "read_file" in allow_line
    assert 'toolName = "*"\ndecision = "deny"' in policy
    assert 'mcpName = "*"\ndecision = "deny"' in policy


@pytest.mark.parametrize("tamper", ["missing", "changed", "yolo", "extra_policy", "second_admin_policy"])
def test_gemini_refuses_to_start_without_the_canonical_policy(fake_cli, tmp_path, tamper, monkeypatch):
    home = gemini_job_home(tmp_path)
    policy = home / ".open-kritt" / "gemini-scan-policy.toml"
    import open_kritt_engine.gemini_harness as gemini_module

    real_command = gemini_module.gemini_command
    if tamper == "missing":
        policy.unlink()
    elif tamper == "changed":
        policy.write_text(policy.read_text().replace('decision = "deny"', 'decision = "allow"'))
    else:
        extra = {
            "yolo": ["--yolo"],
            "extra_policy": ["--policy", str(policy)],
            "second_admin_policy": ["--admin-policy", str(policy)],
        }[tamper]
        monkeypatch.setattr(gemini_module, "gemini_command", lambda *a, **k: [*real_command(*a, **k), *extra])

    with pytest.raises(HarnessError) as exc_info:
        run_gemini(fake_cli, tmp_path, home)

    assert exc_info.value.code == "configuration_error"
    assert exc_info.value.preflight is True
    assert fake_cli.built == []


def test_gemini_without_login_files_fails_before_sending_anything(fake_cli, tmp_path):
    home = gemini_job_home(tmp_path, credentials=False)

    with pytest.raises(HarnessError) as exc_info:
        run_gemini(fake_cli, tmp_path, home)

    assert exc_info.value.code == "auth_failed"
    assert exc_info.value.retryable is False
    assert fake_cli.built == []


def test_gemini_harness_refuses_other_providers_and_tool_free_generation(tmp_path):
    for provider in ("openrouter", "codex", None):
        with pytest.raises(HarnessError) as exc_info:
            GeminiHarness(timeout_seconds=5, model_provider=provider).run(
                prompt="p", schema=schema(), repo_dir=str(tmp_path), model="auto", env={"HOME": str(tmp_path)}
            )
        assert exc_info.value.code == "configuration_error"
    with pytest.raises(HarnessError) as exc_info:
        GeminiHarness(timeout_seconds=5, model_provider="gemini").run(
            prompt="p", schema=schema(), repo_dir=str(tmp_path), model="auto", env={}, allow_tools=False
        )
    assert exc_info.value.code == "configuration_error"


@pytest.mark.parametrize(
    ("mode", "code", "retryable"),
    [
        ("quota", "account_quota_limited", True),
        ("safety", "cyber_safety_blocked", False),
        ("auth", "auth_failed", False),
        ("garbage", "invalid_output", True),
        ("unknown", "model_process_error", True),
    ],
)
def test_gemini_errors_map_to_harness_codes(fake_cli, tmp_path, mode, code, retryable):
    home = gemini_job_home(tmp_path)

    with pytest.raises(HarnessError) as exc_info:
        run_gemini(fake_cli, tmp_path, home, mode=mode)

    error = exc_info.value
    assert error.code == code
    assert error.retryable is retryable
    assert "rt-secret" not in (error.public_message or "")
    if mode == "quota":
        assert error.retry_after_seconds == pytest.approx(9000.0)


def test_cyber_safety_blocks_are_never_retried_by_default():
    error = HarnessError("blocked", code="cyber_safety_blocked")

    assert error.retryable is False
    default = EngineConfig.from_env().cyber_safety_retry_count
    assert default == 0
    assert harness_failure_retry_count(error, retry_count=3, cyber_safety_retry_count=default) == 0


def test_gemini_timeout_is_a_timeout(fake_cli, tmp_path, monkeypatch):
    home = gemini_job_home(tmp_path)
    fake_cli.set_mode("ok")

    def slow(*args, **kwargs):
        raise harnesses.subprocess.TimeoutExpired(cmd="gemini", timeout=1)

    monkeypatch.setattr(harnesses.subprocess, "run", slow)
    with pytest.raises(HarnessError) as exc_info:
        run_gemini(fake_cli, tmp_path, home)
    assert exc_info.value.code == "timeout"


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("You have exhausted your daily quota on this model.", "account_quota_limited"),
        ("Usage limit reached for all Pro models.", "account_quota_limited"),
        ('{"finishReason": "PROHIBITED_CONTENT"}', "cyber_safety_blocked"),
        ("The model response was blocked due to safety settings.", "cyber_safety_blocked"),
        ("invalid_grant: Token has been expired or revoked.", "auth_failed"),
        ("MODEL_CAPACITY_EXHAUSTED", "model_capacity"),
        ("status: 429 Too Many Requests", "rate_limited"),
        ("completely unknown failure", "model_process_error"),
    ],
)
def test_gemini_error_text_classification(text, code):
    assert harnesses._classified_harness_error(text, harness="gemini-cli").code == code


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("You've hit your usage limit", "account_quota_limited"),
        ("Authentication required. Please run 'cursor-agent login' first.", "auth_failed"),
        ("flagged for possible cybersecurity risk", "cyber_safety_blocked"),
        ("completely unknown failure", "model_process_error"),
    ],
)
def test_cursor_error_text_classification(text, code):
    assert harnesses._classified_harness_error(text, harness="cursor").code == code


def test_subscription_phrases_do_not_change_other_harnesses():
    text = "Manual authorization is required; quota will reset after 1h"
    assert subscription_providers.classify_output(text, "codex") is None
    assert subscription_providers.classify_output(text, "claude-code") is None
    assert harnesses._classified_harness_error(text, harness="codex").code == "model_process_error"


# --------------------------------------------------------------------------
# Cursor harness on a subscription login
# --------------------------------------------------------------------------


def test_cursor_subscription_runs_on_copied_login_without_api_keys(fake_cli, tmp_path):
    home = cursor_job_home(tmp_path)

    result = run_cursor(fake_cli, tmp_path, home, extra_env={"CURSOR_API_KEY": "operator-key"})

    assert result.payload["results"] == []
    seen = fake_cli.record()
    assert "CURSOR_API_KEY" not in seen["env"]
    assert seen["stdin"] == "scan this <prompt>"
    argv = seen["argv"]
    assert argv[argv.index("--model") + 1] == "auto"
    built = fake_cli.built[-1]
    assert built["egress_policy"] == "cursor"
    assert built["workspace_readonly"] is True
    assert built["extra_container_env"] == {"NO_OPEN_BROWSER": "1"}


def test_cursor_job_home_copies_login_and_denies_writes_web_and_mcp(tmp_path):
    home = cursor_job_home(tmp_path)

    assert (home / ".config" / "cursor" / "auth.json").exists()
    assert stat.S_IMODE((home / ".config" / "cursor" / "auth.json").stat().st_mode) == 0o600
    assert not (home / ".cursor" / "mcp.json").exists()
    config = json.loads((home / ".cursor" / "cli-config.json").read_text())
    assert config["authInfo"]["email"] == "c@example.com"
    for rule in subscription_providers.CURSOR_DENIED_PERMISSIONS:
        assert rule in config["permissions"]["deny"]
    assert "Write(**)" not in config["permissions"]["allow"]


def test_cursor_credential_locations_are_configurable(tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_CURSOR_CREDENTIAL_FILES", ".local/share/cursor/token.json, ../escape, /abs")
    login = tmp_path / "login"
    (login / ".local/share/cursor").mkdir(parents=True)
    (login / ".local/share/cursor/token.json").write_text("{}")
    home = tmp_path / "home"

    copied = subscription_providers.prepare_job_home("cursor", login, home)

    assert copied == [".local/share/cursor/token.json"]
    assert subscription_providers.has_login_material("cursor", home)


@pytest.mark.parametrize(
    ("mode", "code"),
    [("quota", "account_quota_limited"), ("safety", "cyber_safety_blocked"), ("auth", "auth_failed")],
)
def test_cursor_subscription_errors_map_to_harness_codes(fake_cli, tmp_path, mode, code):
    home = cursor_job_home(tmp_path)

    with pytest.raises(HarnessError) as exc_info:
        run_cursor(fake_cli, tmp_path, home, mode=mode)

    assert exc_info.value.code == code


def test_cursor_subscription_invalid_output(fake_cli, tmp_path):
    home = cursor_job_home(tmp_path)

    with pytest.raises(HarnessError) as exc_info:
        run_cursor(fake_cli, tmp_path, home, mode="garbage")

    assert exc_info.value.code == "invalid_output"


def test_cursor_subscription_without_login_fails_closed(fake_cli, tmp_path):
    home = cursor_job_home(tmp_path, credentials=False)

    with pytest.raises(HarnessError) as exc_info:
        run_cursor(fake_cli, tmp_path, home, extra_env={"CURSOR_API_KEY": "operator-key"})

    assert exc_info.value.code == "auth_failed"
    assert fake_cli.built == []


def test_cursor_still_refuses_while_scan_web_tools_are_off(fake_cli, tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    home = cursor_job_home(tmp_path)

    with pytest.raises(HarnessError) as exc_info:
        run_cursor(fake_cli, tmp_path, home)

    assert exc_info.value.code == "configuration_error"
    assert fake_cli.built == []


def test_gemini_passes_the_web_tools_gate_when_scan_web_tools_are_off(fake_cli, tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    home = gemini_job_home(tmp_path)

    assert run_gemini(fake_cli, tmp_path, home).payload["results"] == []


def test_web_tools_gate_rejects_unverified_gemini_commands(tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_DISABLE_SCAN_WEB_TOOLS", "true")
    policy = tmp_path / "policy.toml"
    policy.write_text(scan_isolation.GEMINI_SCAN_ADMIN_POLICY)
    good = gemini_command("gemini", model="auto", policy_path=str(policy))

    scan_isolation.enforce_scan_runner_web_tools(good)
    for bad in (
        ["gemini", "--prompt", "x"],
        [*good, "-y"],
        [*good, "--allowed-mcp-server-names", "evil"],
        [part if part != "default" else "yolo" for part in good],
    ):
        with pytest.raises(HarnessError):
            scan_isolation.enforce_scan_runner_web_tools(bad)


# --------------------------------------------------------------------------
# Egress
# --------------------------------------------------------------------------


def _proxy_mode(monkeypatch, mapping):
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    monkeypatch.setenv("ENGINE_SCAN_EGRESS_PROVIDER_PROXIES", mapping)


@pytest.mark.parametrize("runner", ["gemini", "cursor"])
def test_proxy_mode_requires_a_dedicated_provider_proxy(fake_cli, tmp_path, monkeypatch, runner):
    _proxy_mode(monkeypatch, "codex=open-kritt-egress-proxy-codex")
    home = gemini_job_home(tmp_path) if runner == "gemini" else cursor_job_home(tmp_path)

    with pytest.raises(HarnessError) as exc_info:
        (run_gemini if runner == "gemini" else run_cursor)(fake_cli, tmp_path, home)

    assert exc_info.value.code == "configuration_error"
    assert f"'{runner}'" in exc_info.value.public_message
    assert fake_cli.built == []


def test_proxy_mode_routes_each_provider_to_its_own_proxy(monkeypatch):
    _proxy_mode(
        monkeypatch,
        "gemini=open-kritt-egress-proxy-gemini,cursor=open-kritt-egress-proxy-cursor,codex=open-kritt-egress-proxy-codex",
    )
    settings = scan_isolation.scan_egress_settings()

    assert settings.container_for("gemini") == "open-kritt-egress-proxy-gemini"
    assert settings.container_for("cursor") == "open-kritt-egress-proxy-cursor"
    scan_isolation.require_provider_egress_proxy("gemini")
    scan_isolation.require_provider_egress_proxy("cursor")
    args = scan_isolation.scan_runner_egress_docker_args("gemini")
    assert f"{scan_isolation.EGRESS_POLICY_LABEL_KEY}=gemini" in args


def test_open_egress_mode_does_not_require_a_provider_proxy():
    scan_isolation.require_provider_egress_proxy("gemini")


def test_compose_declares_minimal_provider_allowlists():
    compose = (Path(__file__).resolve().parents[2] / "docker-compose.yml").read_text()

    assert "egress-proxy-gemini:" in compose
    assert "${ENGINE_SCAN_EGRESS_ALLOW_GEMINI:-cloudcode-pa.googleapis.com:443,oauth2.googleapis.com:443}" in compose
    assert "egress-proxy-cursor:" in compose
    assert "${ENGINE_SCAN_EGRESS_ALLOW_CURSOR:-api2.cursor.sh:443" in compose


def test_real_docker_command_mounts_the_workspace_read_only(tmp_path, monkeypatch):
    data_dir = tmp_path / "engine-data"
    repo = data_dir / "jobs" / "metadata-9" / "repos"
    home = data_dir / "jobs" / "metadata-9" / "home"
    repo.mkdir(parents=True)
    home.mkdir(parents=True)
    monkeypatch.setenv("ENGINE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("ENGINE_DOCKER_DATA_DIR_HOST", str(tmp_path / "host"))
    monkeypatch.setattr(harnesses.shutil, "which", lambda name, path=None: "docker" if name == "docker" else None)

    cmd = harnesses._scan_docker_command(
        ["gemini", "--admin-policy", str(home / ".open-kritt" / "p.toml")],
        str(repo),
        {"HOME": str(home), "GEMINI_API_KEY": "never"},
        egress_policy="gemini",
        extra_container_env={"GEMINI_RESTRICTED_MODE": "true", "HOME": "/elsewhere"},
        workspace_readonly=True,
    )

    mounts = [cmd[index + 1] for index, part in enumerate(cmd) if part == "--mount"]
    assert any(mount.endswith("dst=/workspace,readonly") for mount in mounts)
    assert "GEMINI_RESTRICTED_MODE=true" in cmd
    assert "HOME=/elsewhere" not in cmd
    assert "GEMINI_API_KEY" not in " ".join(cmd)
    assert cmd[-1] == "/home/runner/.open-kritt/p.toml"


# --------------------------------------------------------------------------
# Access programs, harness selection, environment
# --------------------------------------------------------------------------


@pytest.mark.parametrize(("harness", "provider"), [("gemini-cli", "gemini"), ("cursor", "cursor")])
@pytest.mark.parametrize("program", ["daybreak_blue", "standard", "anything"])
def test_cyber_access_programs_are_rejected_for_subscription_harnesses(harness, provider, program):
    with pytest.raises(HarnessError) as exc_info:
        harness_for(harness, timeout_seconds=5, model_provider=provider, cyber_access_program=program)

    assert exc_info.value.code == "access_program_unavailable"


def test_harness_names_and_providers():
    assert harnesses.normalize_harness_name("gemini") == "gemini-cli"
    assert isinstance(harness_for("gemini-cli", timeout_seconds=5, model_provider="gemini"), GeminiHarness)
    assert isinstance(harness_for("cursor", timeout_seconds=5, model_provider="cursor"), CursorHarness)
    assert {"gemini", "cursor"} <= harnesses.MODEL_PROVIDERS
    assert harnesses._command_harness(["docker", "run", "img", "gemini", "-p"]) == "gemini-cli"
    assert harnesses._command_harness(["docker", "run", "img", "/usr/local/bin/cursor-agent"]) == "cursor"


def test_job_environment_never_carries_api_keys_for_subscription_logins(tmp_path):
    source = {
        "OPEN_KRITT_PROVIDER_CREDENTIALS_PATH": str(tmp_path / "missing.json"),
        "PATH": "/bin",
        "GEMINI_API_KEY": "g",
        "GOOGLE_API_KEY": "g2",
        "CURSOR_API_KEY": "c",
        "CURSOR_AUTH_TOKEN": "c2",
        "OPENROUTER_API_KEY": "o",
        "OPENAI_API_KEY": "x",
        "ANTHROPIC_API_KEY": "y",
        "CURSOR_AGENT_BIN": "/usr/local/bin/cursor-agent",
    }

    assert job_environment("gemini", "gemini-cli", source) == {"PATH": "/bin"}
    assert job_environment("cursor", "cursor", source) == {
        "PATH": "/bin",
        "CURSOR_AGENT_BIN": "/usr/local/bin/cursor-agent",
    }


def test_subscription_harnesses_inline_selected_skills():
    skills = [{"slug": "audit", "name": "Audit", "content": "Trace attacker input"}]

    for harness in ("gemini-cli", "cursor"):
        assert "Trace attacker input" in native_agent_skills_prompt(skills, harness)


# --------------------------------------------------------------------------
# Accounts: selection, enable/disable, usage limits
# --------------------------------------------------------------------------


@pytest.fixture
def gemini_logins(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setenv("OPEN_KRITT_PROVIDER_CREDENTIALS_PATH", str(tmp_path / "credentials" / "providers.json"))
    homes = {}
    for name in ("a", "b"):
        login = tmp_path / "gemini-accounts" / f"account-{name}"
        (login / ".gemini").mkdir(parents=True)
        (login / ".gemini" / "oauth_creds.json").write_text(json.dumps({"login": name}))
        (login / ".gemini" / "google_accounts.json").write_text(json.dumps({"active": f"{name}@example.com"}))
        homes[name] = str(login)
    state = SimpleNamespace(data_dir=data_dir, homes=homes, disabled=[])

    def write():
        lines = [f"ENGINE_GEMINI_HOME={','.join(homes.values())}"]
        if state.disabled:
            lines.append(f"ENGINE_GEMINI_DISABLED_HOMES={','.join(homes[n] for n in state.disabled)}")
        (data_dir / "engine-runtime.env").write_text("\n".join(lines) + "\n")

    def prepare(metadata_id):
        return workspace.prepare_job_workspace(
            str(data_dir),
            metadata_id,
            harness_name="gemini-cli",
            model_provider="gemini",
            account_requirement=AccountRequirement(model="gemini-2.5-pro", access_program=None),
        )

    def login_of(job):
        creds = Path(job.env["HOME"]) / ".gemini" / "oauth_creds.json"
        return json.loads(creds.read_text())["login"] if creds.exists() else None

    state.write = write
    state.prepare = prepare
    state.login_of = login_of
    write()
    workspace._RATE_LIMITED_PROVIDER_HOMES.clear()
    workspace._RATE_LIMITED_PROVIDER_HOME_MARKED_AT.clear()
    return state


def _lease(state, job, fn):
    with workspace.provider_account_lease(
        job.provider_account_provider, job.provider_account_home, data_dir=str(state.data_dir), env=job.env
    ):
        return fn()


def test_gemini_jobs_rotate_across_enabled_logins_and_copy_only_their_credentials(gemini_logins):
    first = gemini_logins.prepare(101)
    second = gemini_logins.prepare(102)

    assert {gemini_logins.login_of(first), gemini_logins.login_of(second)} == {"a", "b"}
    assert first.provider_account_provider == "gemini"
    assert first.provider_account_email in {"a@example.com", "b@example.com"}
    assert "GEMINI_API_KEY" not in first.env


def test_disabled_gemini_login_takes_no_new_jobs(gemini_logins):
    gemini_logins.disabled = ["a"]
    gemini_logins.write()

    for metadata_id in range(200, 204):
        assert gemini_logins.login_of(gemini_logins.prepare(metadata_id)) == "b"


def test_no_configured_login_waits_and_never_falls_back(tmp_path, monkeypatch):
    monkeypatch.setenv("OPEN_KRITT_PROVIDER_CREDENTIALS_PATH", str(tmp_path / "providers.json"))
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "engine-runtime.env").write_text("ENGINE_CODEX_HOME=/root/.codex\n")

    for harness, provider in (("gemini-cli", "gemini"), ("cursor", "cursor")):
        job = workspace.prepare_job_workspace(
            str(data_dir),
            300,
            harness_name=harness,
            model_provider=provider,
            account_requirement=AccountRequirement(model="auto", access_program=None),
        )
        assert job.provider_account_home is None
        assert job.provider_account_wait
        with pytest.raises(HarnessError) as exc_info:
            with workspace.provider_account_lease(
                job.provider_account_provider, job.provider_account_home, data_dir=str(data_dir), env=job.env
            ):
                pytest.fail("nothing may run without an account")
        assert exc_info.value.code == "account_unavailable"
        assert exc_info.value.retryable is True


def test_usage_limit_pauses_the_login_and_moves_jobs_to_the_other(gemini_logins):
    job = gemini_logins.prepare(401)
    exhausted = gemini_logins.login_of(job)

    def quota():
        raise harnesses._classified_harness_error(
            "You have exhausted your daily quota on this model.", harness="gemini-cli"
        )

    with pytest.raises(HarnessError) as exc_info:
        _lease(gemini_logins, job, quota)
    assert exc_info.value.code == "account_quota_limited"
    assert exc_info.value.retryable is True
    assert exc_info.value.reroute is True

    snapshot = POOL.snapshot({"gemini": list(gemini_logins.homes.values())}, data_dir=str(gemini_logins.data_dir))
    states = {entry["path"]: entry["state"] for entry in snapshot["accounts"] if entry["provider"] == "gemini"}
    assert states[gemini_logins.homes[exhausted]] == "exhausted"
    for metadata_id in range(402, 405):
        assert gemini_logins.login_of(gemini_logins.prepare(metadata_id)) != exhausted


def test_safety_block_is_recorded_not_rerouted(gemini_logins):
    job = gemini_logins.prepare(501)

    def blocked():
        raise harnesses._classified_harness_error(
            "Model stream ended due to safety settings (SAFETY)", harness="gemini-cli"
        )

    with pytest.raises(HarnessError) as exc_info:
        _lease(gemini_logins, job, blocked)
    error = exc_info.value
    assert error.code == "cyber_safety_blocked"
    assert error.retryable is False
    assert getattr(error, "reroute", False) is False
    snapshot = POOL.snapshot({"gemini": list(gemini_logins.homes.values())}, data_dir=str(gemini_logins.data_dir))
    assert all(entry["state"] == "available" for entry in snapshot["accounts"] if entry["provider"] == "gemini")


def test_account_status_lists_subscription_logins(gemini_logins):
    POOL.write_status(str(gemini_logins.data_dir), {"gemini": list(gemini_logins.homes.values())})
    payload = json.loads((gemini_logins.data_dir / account_pool.STATUS_FILENAME).read_text())

    entries = [entry for entry in payload["accounts"] if entry["provider"] == "gemini"]
    assert sorted(entry["path"] for entry in entries) == sorted(gemini_logins.homes.values())
    assert "oauth" not in json.dumps(payload)


# --------------------------------------------------------------------------
# Model catalogs
# --------------------------------------------------------------------------


class CatalogDb:
    def __init__(self):
        self.catalogs = {}

    def connect(self):
        db = self

        class Conn:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def commit(self):
                pass

        db._conn = Conn()
        return db._conn

    def upsert_model_catalog(self, conn, *, provider, models, default_model):
        self.catalogs[provider] = (models, default_model)

    def record_model_catalog_error(self, conn, *, provider, error):
        self.catalogs[provider] = ("error", error)


def test_catalogs_are_published_only_for_providers_with_logins(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "engine-runtime.env").write_text(
        "ENGINE_GEMINI_HOME=/logins/g1\nENGINE_CURSOR_MODELS=auto,claude-4.5-sonnet,bad model\n"
    )
    db = CatalogDb()
    refresher = ModelCatalogRefresher(
        db, env={}, subscription_catalogs=lambda: subscription_providers.static_catalogs(data_dir=str(data_dir))
    )

    outcomes = refresher.refresh()

    assert outcomes == {"gemini": True}
    models, default = db.catalogs["gemini"]
    assert default == "auto"
    assert "gemini-2.5-pro" in [model["id"] for model in models]
    assert all("accessPrograms" not in model for model in models)
    assert all(model["thinkingEfforts"] == ["default"] for model in models)

    (data_dir / "engine-runtime.env").write_text(
        "ENGINE_CURSOR_HOME=/logins/c1\nENGINE_CURSOR_MODELS=auto,claude-4.5-sonnet,bad model\n"
    )
    assert refresher.refresh() == {"cursor": True}
    models, default = db.catalogs["cursor"]
    assert [model["id"] for model in models] == ["auto", "claude-4.5-sonnet"]
    assert default == "auto"
