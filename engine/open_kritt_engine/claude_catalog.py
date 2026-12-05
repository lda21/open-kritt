"""Entitlement-aware Claude model catalog for Claude subscription logins.

Subscription (OAuth) logins cannot call Anthropic's API-key-only ``/v1/models``
endpoint, so this module asks Claude Code itself, through officially supported
interfaces only:

* Discovery: the Claude Agent SDK control protocol. An ``initialize`` control
  request returns the models that this login can use, with their supported
  effort levels (the data behind ``query.supportedModels()``). No model request
  is made.
* Verification-gated models (for example Claude Mythos, which Anthropic serves
  only to organizations verified through programs such as the Cyber
  Verification Program) are not listed by discovery. An operator may name them
  in ``ENGINE_CLAUDE_VERIFIED_ACCESS_MODELS``. Each one is offered only after a
  minimal, tool-free request through Claude Code succeeds *and* is answered by
  that exact model on every active subscription account. Provider denial
  keeps the model out of the catalog; nothing is bypassed or substituted.

Every Claude Code run uses a disposable home holding a snapshot taken with
``prepare_claude_job_credentials`` (the same path scan jobs use), with
API-key and alternate-provider variables removed so only the subscription
login is exercised.
"""

from __future__ import annotations

import json
import logging
import os
import re
import select
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .claude_auth import CLAUDE_CREDENTIAL_FILENAMES, prepare_claude_job_credentials

LOGGER = logging.getLogger("open_kritt_engine")

VERIFIED_ACCESS_MODELS_ENV = "ENGINE_CLAUDE_VERIFIED_ACCESS_MODELS"
SUBSCRIPTION_DISCOVERY_ENV = "ENGINE_CLAUDE_SUBSCRIPTION_DISCOVERY"
DISCOVERY_TTL_ENV = "ENGINE_CLAUDE_DISCOVERY_TTL_SECONDS"
VERIFICATION_TTL_ENV = "ENGINE_CLAUDE_VERIFICATION_TTL_SECONDS"
DEFAULT_DISCOVERY_TTL_SECONDS = 60 * 60
DEFAULT_VERIFICATION_TTL_SECONDS = 24 * 60 * 60
DENIED_RETRY_SECONDS = 60 * 60
CLI_TIMEOUT_SECONDS = 90
SNAPSHOT_WINDOW_SECONDS = 10 * 60
MAX_PROTOCOL_LINE_BYTES = 2 * 1024 * 1024

CLAUDE_MODEL_ID_RE = re.compile(r"^claude-[a-z0-9][a-z0-9.-]{1,80}$")
EFFORT_ORDER = ("low", "medium", "high", "xhigh", "max")

# The Claude Code model IDs OpenKritt v1.4.1 offered to subscription logins.
# They stay selectable so existing scans, presets and duplicated scans keep
# validating; discovered and verified models are added to them.
BASELINE_MODELS: tuple[dict[str, Any], ...] = (
    {"id": "claude-fable-5", "label": "Fable 5", "thinkingEfforts": list(EFFORT_ORDER)},
    {"id": "claude-opus-5", "label": "Opus 5", "thinkingEfforts": list(EFFORT_ORDER)},
    {"id": "claude-opus-4-8", "label": "Opus 4.8", "thinkingEfforts": list(EFFORT_ORDER)},
    {"id": "claude-opus-4-7", "label": "Opus 4.7", "thinkingEfforts": list(EFFORT_ORDER)},
    {"id": "claude-opus-4-6", "label": "Opus 4.6", "thinkingEfforts": ["low", "medium", "high", "max"]},
    {"id": "claude-sonnet-5", "label": "Sonnet 5", "thinkingEfforts": list(EFFORT_ORDER)},
)
BASELINE_DEFAULT_MODEL = "claude-sonnet-5"

# Effort levels documented by Anthropic for verification-gated models
# (platform.claude.com/docs/en/build-with-claude/effort: Mythos 5.2 follows the
# Fable 5.2 guidance, "supports all five effort levels", default high).
VERIFIED_MODEL_METADATA: dict[str, dict[str, Any]] = {
    "claude-mythos-5-2": {"label": "Mythos 5.2", "thinkingEfforts": list(EFFORT_ORDER)},
}

# Variables that would route Claude Code away from the subscription login.
_ALTERNATE_AUTH_VARIABLES = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_MODEL",
    "CLAUDE_CODE_MODEL_PROVIDER",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
)
_ISOLATION_FLAGS = (
    "--safe-mode",
    "--disable-slash-commands",
    "--tools",
    "",
    "--permission-mode",
    "dontAsk",
    "--strict-mcp-config",
    "--mcp-config",
    '{"mcpServers":{}}',
    "--setting-sources",
    "",
    "--settings",
    "{}",
    "--no-session-persistence",
)
# A probe result that says nothing about entitlement (quota, overload, network).
_TRANSIENT_RE = re.compile(r"rate.?limit|usage limit|overloaded|timed? ?out|temporar|try again|529|503|502", re.I)


class ClaudeCatalogError(RuntimeError):
    """Claude Code could not report a usable subscription catalog."""


def _env_flag(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_seconds(name: str, default: int) -> int:
    try:
        return max(60, int(os.getenv(name, "") or default))
    except ValueError:
        return default


def verified_access_models(raw: str | None = None) -> list[str]:
    """Return operator-requested verification-gated model IDs, validated."""

    raw = os.getenv(VERIFIED_ACCESS_MODELS_ENV, "") if raw is None else raw
    models: list[str] = []
    for part in re.split(r"[\s,]+", raw or ""):
        model = part.strip()
        if model and CLAUDE_MODEL_ID_RE.match(model) and model not in models:
            models.append(model)
    return models


def subscription_homes(homes: Iterable[str]) -> list[str]:
    """Keep only configured Claude homes that hold a subscription credential."""

    result: list[str] = []
    for home in homes:
        path = Path(home)
        if any((path / name).is_file() for name in CLAUDE_CREDENTIAL_FILENAMES) and home not in result:
            result.append(home)
    return result


def _efforts(values: Any) -> list[str]:
    if not isinstance(values, list):
        return []
    found = {str(value).strip().lower() for value in values if isinstance(value, str)}
    return [effort for effort in EFFORT_ORDER if effort in found]


def _label(entry: Mapping[str, Any], model_id: str) -> str:
    description = entry.get("description")
    if isinstance(description, str):
        head = description.split("·", 1)[0].strip()
        if 0 < len(head) <= 60 and not any(ord(char) < 32 for char in head):
            return head
    return model_id


def parse_initialize_models(models: Any) -> list[dict[str, Any]]:
    """Turn the SDK ``initialize`` model list into catalog entries.

    Aliases (``default``, ``opus`` ...) are reported with the full model ID
    they resolve to; only full ``claude-*`` IDs are kept so a scan pins the
    exact model instead of an alias that can move.
    """

    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    if not isinstance(models, list):
        return result
    for entry in models:
        if not isinstance(entry, Mapping):
            continue
        candidate = entry.get("resolvedModel") or entry.get("value")
        model_id = candidate.strip() if isinstance(candidate, str) else ""
        if not CLAUDE_MODEL_ID_RE.match(model_id) or model_id in seen:
            continue
        seen.add(model_id)
        efforts = _efforts(entry.get("supportedEffortLevels")) if entry.get("supportsEffort") is not False else []
        result.append({"id": model_id, "label": _label(entry, model_id), "thinkingEfforts": efforts or ["default"]})
    return result


class ClaudeCodeRunner:
    """Run Claude Code against a credential snapshot of one subscription home."""

    def __init__(
        self,
        *,
        timeout_seconds: float = CLI_TIMEOUT_SECONDS,
        popen: Callable[..., Any] = subprocess.Popen,
        run_process: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
        prepare_credentials: Callable[..., int | None] = prepare_claude_job_credentials,
    ):
        self.timeout_seconds = max(5.0, float(timeout_seconds))
        self._popen = popen
        self._run_process = run_process
        self._prepare_credentials = prepare_credentials

    def _snapshot(self, source_home: str, temp_root: Path) -> dict[str, str]:
        claude_home = temp_root / ".claude"
        claude_home.mkdir(mode=0o700)
        if (
            self._prepare_credentials(Path(source_home), claude_home, harness_timeout_seconds=SNAPSHOT_WINDOW_SECONDS)
            is None
        ):
            raise ClaudeCatalogError("Claude subscription credential is missing")
        (claude_home / ".claude.json").write_text("{}\n", encoding="utf-8")
        env = {key: value for key, value in os.environ.items() if key not in _ALTERNATE_AUTH_VARIABLES}
        env.update(
            {
                "HOME": str(temp_root),
                "CLAUDE_HOME": str(claude_home),
                "CLAUDE_CONFIG_DIR": str(claude_home),
                "NO_COLOR": "1",
                "TERM": "dumb",
            }
        )
        return env

    def discover(self, source_home: str) -> list[dict[str, Any]]:
        with tempfile.TemporaryDirectory(prefix="open-kritt-claude-catalog-") as temp_name:
            temp_root = Path(temp_name)
            env = self._snapshot(source_home, temp_root)
            command = [
                "claude",
                "-p",
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json",
                "--verbose",
                *_ISOLATION_FLAGS,
            ]
            try:
                proc = self._popen(
                    command,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    cwd=temp_name,
                    env=env,
                    text=True,
                )
            except OSError as exc:
                raise ClaudeCatalogError("Could not start Claude Code model discovery") from exc
            try:
                request = {
                    "type": "control_request",
                    "request_id": "open-kritt-models",
                    "request": {"subtype": "initialize"},
                }
                proc.stdin.write(json.dumps(request) + "\n")
                proc.stdin.flush()
                response = self._read_control_response(proc, "open-kritt-models")
            finally:
                _stop(proc)
        payload = response.get("response") if isinstance(response.get("response"), Mapping) else response
        models = parse_initialize_models(payload.get("models") if isinstance(payload, Mapping) else None)
        if not models:
            raise ClaudeCatalogError("Claude Code reported no models for this login")
        return models

    def _read_control_response(self, proc, request_id: str) -> Mapping[str, Any]:
        deadline = time.monotonic() + self.timeout_seconds
        while time.monotonic() < deadline:
            ready, _, _ = select.select([proc.stdout], [], [], max(0.1, min(1.0, deadline - time.monotonic())))
            if not ready:
                continue
            line = proc.stdout.readline(MAX_PROTOCOL_LINE_BYTES)
            if not line:
                break
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(message, Mapping) or message.get("type") != "control_response":
                continue
            body = message.get("response")
            if not isinstance(body, Mapping) or body.get("request_id") not in (None, request_id):
                continue
            if body.get("subtype") == "error":
                raise ClaudeCatalogError("Claude Code rejected the model discovery request")
            return body
        raise ClaudeCatalogError("Timed out while reading the Claude Code model list")

    def probe(self, source_home: str, model: str) -> str:
        """Return ``verified``, ``denied`` or ``unknown`` for one model."""

        with tempfile.TemporaryDirectory(prefix="open-kritt-claude-verify-") as temp_name:
            env = self._snapshot(source_home, Path(temp_name))
            command = [
                "claude",
                "-p",
                "--model",
                model,
                "--effort",
                "low",
                *_ISOLATION_FLAGS,
                "--output-format",
                "json",
            ]
            try:
                result = self._run_process(
                    command,
                    input="Reply with OK.",
                    text=True,
                    capture_output=True,
                    check=False,
                    timeout=self.timeout_seconds,
                    cwd=temp_name,
                    env=env,
                )
            except (OSError, subprocess.SubprocessError):
                return "unknown"
        try:
            payload = json.loads(result.stdout or "")
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, Mapping):
            usage = payload.get("modelUsage")
            served = set(usage) if isinstance(usage, Mapping) else set()
            if result.returncode == 0 and payload.get("is_error") is False and model in served:
                return "verified"
            message = payload.get("result")
            message = message if isinstance(message, str) else ""
        else:
            message = (result.stdout or "") + (result.stderr or "")
        if _TRANSIENT_RE.search(message[:2000]):
            return "unknown"
        return "denied"


def _stop(proc) -> None:
    for closer in (getattr(proc.stdin, "close", None),):
        try:
            if closer:
                closer()
        except OSError:
            pass
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


class ClaudeSubscriptionCatalog:
    """Build and cache the subscription catalog across all configured logins."""

    def __init__(
        self,
        *,
        runner: ClaudeCodeRunner | None = None,
        clock: Callable[[], float] = time.time,
        discovery_ttl_seconds: int | None = None,
        verification_ttl_seconds: int | None = None,
    ):
        self.runner = runner or ClaudeCodeRunner()
        self.clock = clock
        self.discovery_ttl = discovery_ttl_seconds or _env_seconds(DISCOVERY_TTL_ENV, DEFAULT_DISCOVERY_TTL_SECONDS)
        self.verification_ttl = verification_ttl_seconds or _env_seconds(
            VERIFICATION_TTL_ENV, DEFAULT_VERIFICATION_TTL_SECONDS
        )
        self._lock = threading.Lock()
        self._discovered: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self._verified: dict[tuple[str, str], tuple[float, str]] = {}

    def fetch(
        self, homes: Sequence[str], gated_models: Sequence[str] | None = None
    ) -> tuple[list[dict[str, Any]], str]:
        homes = list(dict.fromkeys(homes))
        if not homes:
            raise ClaudeCatalogError("No Claude subscription login is configured")
        gated = verified_access_models() if gated_models is None else list(gated_models)
        with self._lock:
            discovered = self._discovered_for_all(homes)
            models = [dict(model) for model in BASELINE_MODELS]
            known = {model["id"] for model in models}
            for model in discovered:
                if model["id"] not in known:
                    models.append(model)
                    known.add(model["id"])
            for model_id in gated:
                if model_id in known:
                    continue
                if all(self._verification(home, model_id) == "verified" for home in homes):
                    metadata = VERIFIED_MODEL_METADATA.get(model_id, {})
                    models.append(
                        {
                            "id": model_id,
                            "label": metadata.get("label", model_id),
                            "thinkingEfforts": list(metadata.get("thinkingEfforts", ["default"])),
                        }
                    )
                    known.add(model_id)
        for model in models:
            model["isDefault"] = model["id"] == BASELINE_DEFAULT_MODEL
        return models, BASELINE_DEFAULT_MODEL

    def _discovered_for_all(self, homes: Sequence[str]) -> list[dict[str, Any]]:
        per_home: list[list[dict[str, Any]]] = []
        now = self.clock()
        for home in homes:
            cached = self._discovered.get(home)
            if cached is None or now - cached[0] >= self.discovery_ttl:
                try:
                    cached = (now, self.runner.discover(home))
                except ClaudeCatalogError:
                    if cached is None:
                        raise
                    LOGGER.warning("Claude model discovery failed; keeping the previous result")
                self._discovered[home] = cached
            per_home.append(cached[1])
        # A model is offered only when every login that jobs rotate across has it.
        first, rest = per_home[0], per_home[1:]
        result = []
        for model in first:
            others = [next((m for m in models if m["id"] == model["id"]), None) for models in rest]
            if any(other is None for other in others):
                continue
            efforts = [e for e in model["thinkingEfforts"] if all(e in other["thinkingEfforts"] for other in others)]
            result.append({**model, "thinkingEfforts": efforts or ["default"]})
        return result

    def _verification(self, home: str, model: str) -> str:
        now = self.clock()
        cached = self._verified.get((home, model))
        if cached is not None:
            age = now - cached[0]
            if (cached[1] == "verified" and age < self.verification_ttl) or (
                cached[1] == "denied" and age < DENIED_RETRY_SECONDS
            ):
                return cached[1]
        outcome = self.runner.probe(home, model)
        if outcome == "unknown":
            # Quota or transport trouble says nothing about entitlement: keep a
            # previous answer if there is one, otherwise do not offer the model.
            LOGGER.warning("could not verify Claude model access for %s; will retry", model)
            return cached[1] if cached is not None else "unknown"
        self._verified[(home, model)] = (now, outcome)
        LOGGER.info("Claude model access for %s: %s", model, outcome)
        return outcome


def subscription_discovery_enabled() -> bool:
    return _env_flag(SUBSCRIPTION_DISCOVERY_ENV, True)
