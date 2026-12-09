"""Google (Gemini CLI) and Cursor subscription logins.

Both providers run the vendor's official command-line agent on the operator's
own login, the same way Codex and Claude subscriptions do:

* **Accounts.** Each login is a folder (the login's ``HOME``) written by the
  backend's sign-in flow. ``ENGINE_GEMINI_HOME`` / ``ENGINE_CURSOR_HOME`` list
  them; ``ENGINE_*_DISABLED_HOMES`` keeps one from new jobs. There is no default
  login: with none configured a job waits (``account_unavailable``) instead of
  falling back to anything else.
* **Credentials.** Only the login files are copied (mode 0600) into the job's
  private home. Nothing is put on a command line, in the prompt, in the job
  environment or in logs, and no API key of any provider reaches these runners.
* **Runner.** The CLI runs in the same per-job Docker runner as the other
  harnesses, with the repository mounted read-only and, in proxy egress mode,
  only behind its own provider proxy (``gemini`` / ``cursor``).
* **Gemini tools.** An admin-tier policy (``--admin-policy``) allows only the
  read-only file tools and denies every other tool, MCP tool and subagent; the
  workspace is never trusted, so repository settings, ``.env`` files, policies,
  MCP servers and extensions are not loaded.
* **Errors.** Provider answers map onto the existing ``HarnessError`` codes:
  usage limits pause the account (``account_quota_limited``), safety blocks are
  ``cyber_safety_blocked`` (recorded, never retried or re-routed), login
  problems are ``auth_failed``. Anything unrecognised keeps the generic codes.
"""

from __future__ import annotations

import json
import os
import re
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import scan_isolation
from .runtime_config import runtime_value

GEMINI_PROVIDER = "gemini"
CURSOR_PROVIDER = "cursor"
SUBSCRIPTION_PROVIDERS = (GEMINI_PROVIDER, CURSOR_PROVIDER)
GEMINI_HARNESS = "gemini-cli"
CURSOR_HARNESS = "cursor"
PROVIDER_HARNESSES = {GEMINI_PROVIDER: GEMINI_HARNESS, CURSOR_PROVIDER: CURSOR_HARNESS}
PROVIDER_LABELS = {GEMINI_PROVIDER: "Google (Gemini CLI)", CURSOR_PROVIDER: "Cursor"}
HOME_SETTINGS = {GEMINI_PROVIDER: "ENGINE_GEMINI_HOME", CURSOR_PROVIDER: "ENGINE_CURSOR_HOME"}
DISABLED_HOME_SETTINGS = {
    GEMINI_PROVIDER: "ENGINE_GEMINI_DISABLED_HOMES",
    CURSOR_PROVIDER: "ENGINE_CURSOR_DISABLED_HOMES",
}
MODEL_SETTINGS = {GEMINI_PROVIDER: "ENGINE_GEMINI_MODELS", CURSOR_PROVIDER: "ENGINE_CURSOR_MODELS"}

# ---------------------------------------------------------------------------
# Login material
# ---------------------------------------------------------------------------

# Gemini CLI keeps a "Login with Google" session in ~/.gemini/oauth_creds.json
# (plain file storage; the keychain/encrypted store is only used when forced).
GEMINI_OAUTH_CREDS = ".gemini/oauth_creds.json"
GEMINI_ACCOUNTS_FILE = ".gemini/google_accounts.json"
GEMINI_CREDENTIAL_FILES = (GEMINI_OAUTH_CREDS, GEMINI_ACCOUNTS_FILE)
GEMINI_REQUIRED_CREDENTIAL_FILES = (GEMINI_OAUTH_CREDS,)

# cursor-agent's credential file location is not documented. These are the
# locations reported for Linux; the operator can override the list with
# ENGINE_CURSOR_CREDENTIAL_FILES once verified (paths relative to the login HOME).
CURSOR_CREDENTIAL_FILES_SETTING = "ENGINE_CURSOR_CREDENTIAL_FILES"
DEFAULT_CURSOR_CREDENTIAL_FILES = (".config/cursor/auth.json", ".cursor/auth.json", ".cursor/credentials")
CURSOR_CLI_CONFIG = ".cursor/cli-config.json"

# Cursor permission rules (cli-config.json). Cursor documents deny rules as
# overriding allow rules and --force; they are best effort, which is why the
# Cursor harness still refuses to run when scan web tools are switched off.
CURSOR_DENIED_PERMISSIONS = ("Write(**)", "WebFetch(*)", "Mcp(*:*)")

# ---------------------------------------------------------------------------
# Gemini runner configuration
# ---------------------------------------------------------------------------

GEMINI_READ_ONLY_TOOLS = scan_isolation.GEMINI_READ_ONLY_TOOLS
GEMINI_ADMIN_POLICY_RELATIVE = ".open-kritt/gemini-scan-policy.toml"
GEMINI_SETTINGS_RELATIVE = ".gemini/settings.json"
GEMINI_USER_SETTINGS: dict[str, Any] = {
    "security": {
        "auth": {"selectedType": "oauth-personal", "enforcedType": "oauth-personal"},
        # Folder trust is off and GEMINI_RESTRICTED_MODE marks the workspace
        # untrusted: the repository's own .gemini settings, policies, .env and
        # MCP servers are never loaded, and headless mode does not stop on trust.
        "folderTrust": {"enabled": False},
        "disableYoloMode": True,
        "disableAlwaysAllow": True,
    },
    "privacy": {"usageStatisticsEnabled": False},
    "telemetry": {"enabled": False, "logPrompts": False},
    "general": {
        "enableAutoUpdate": False,
        "enableAutoUpdateNotification": False,
        "checkpointing": {"enabled": False},
    },
    "tools": {"core": list(GEMINI_READ_ONLY_TOOLS)},
    "mcpServers": {},
    "skills": {"enabled": False},
    "hooksConfig": {"enabled": False},
    "experimental": {"enableAgents": False},
    "admin": {
        "secureModeEnabled": True,
        "extensions": {"enabled": False},
        "mcp": {"enabled": False},
        "skills": {"enabled": False},
    },
    "advanced": {
        "excludedEnvVars": [
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "GOOGLE_CLOUD_PROJECT",
            "GOOGLE_GEMINI_BASE_URL",
            "CODE_ASSIST_ENDPOINT",
        ]
    },
}
# Fixed environment of a Gemini runner container. No key or token is ever set here.
GEMINI_CONTAINER_ENV = {
    "GEMINI_RESTRICTED_MODE": "true",
    "GEMINI_TELEMETRY_ENABLED": "false",
    "NO_BROWSER": "true",
    "GEMINI_CLI_NO_RELAUNCH": "true",
}
CURSOR_CONTAINER_ENV = {"NO_OPEN_BROWSER": "1"}
HARNESS_INSTRUCTION = (
    "Read the full task from standard input, complete it by reading this workspace, "
    "and return only the requested structured JSON."
)

# ---------------------------------------------------------------------------
# Model catalogs
# ---------------------------------------------------------------------------

# Neither CLI offers a model list without a signed-in network call, so the
# catalogs are declared here and can be replaced per deployment with
# ENGINE_GEMINI_MODELS / ENGINE_CURSOR_MODELS (comma-separated, first = default).
STATIC_MODELS: dict[str, tuple[tuple[str, str], ...]] = {
    GEMINI_PROVIDER: (
        ("auto", "Auto (Gemini CLI routing)"),
        ("gemini-3.1-pro-preview", "Gemini 3.1 Pro (preview)"),
        ("gemini-3-pro-preview", "Gemini 3 Pro (preview)"),
        ("gemini-2.5-pro", "Gemini 2.5 Pro"),
        ("gemini-3.5-flash", "Gemini 3.5 Flash"),
    ),
    CURSOR_PROVIDER: (("auto", "Auto (Cursor routing)"),),
}
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")


def is_subscription_provider(provider: str | None) -> bool:
    return str(provider or "") in SUBSCRIPTION_PROVIDERS


def account_provider_for(harness: str | None, model_provider: str | None) -> str | None:
    """The subscription account a job needs, when its harness and provider match one."""

    provider = str(model_provider or "")
    if provider in SUBSCRIPTION_PROVIDERS and PROVIDER_HARNESSES[provider] == harness:
        return provider
    return None


def split_home_list(raw: str | None) -> list[str]:
    raw = (raw or "").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, list):
        parts = [str(part).strip() for part in parsed]
    else:
        separator = "," if "," in raw else os.pathsep
        parts = [part.strip().strip('"').strip("'") for part in raw.split(separator)]
    seen: set[str] = set()
    homes: list[str] = []
    for part in parts:
        if not part:
            continue
        home = str(Path(part).expanduser())
        if home not in seen:
            seen.add(home)
            homes.append(home)
    return homes


def configured_homes(provider: str, *, data_dir: str | None = None) -> list[str]:
    """Login homes for a subscription provider. Never a default: none configured means none."""

    setting = HOME_SETTINGS.get(provider)
    if setting is None:
        return []
    return split_home_list(runtime_value(setting, "", data_dir=data_dir))


def no_account_message(provider: str) -> str:
    label = PROVIDER_LABELS.get(provider, provider)
    return (
        f"No {label} account is signed in and enabled. Add one in Accounts; "
        "the job waits and nothing was sent to the provider."
    )


# ---------------------------------------------------------------------------
# Job home preparation
# ---------------------------------------------------------------------------


def _safe_relative(path: str) -> str | None:
    candidate = Path(path.strip())
    if not path.strip() or candidate.is_absolute() or ".." in candidate.parts:
        return None
    return str(candidate)


def cursor_credential_files(data_dir: str | None = None) -> tuple[str, ...]:
    raw = runtime_value(CURSOR_CREDENTIAL_FILES_SETTING, "", data_dir=data_dir) or ""
    configured = [_safe_relative(part) for part in raw.split(",") if part.strip()]
    files = tuple(part for part in configured if part)
    return files or DEFAULT_CURSOR_CREDENTIAL_FILES


def credential_files(provider: str, data_dir: str | None = None) -> tuple[str, ...]:
    if provider == GEMINI_PROVIDER:
        return GEMINI_CREDENTIAL_FILES
    if provider == CURSOR_PROVIDER:
        return cursor_credential_files(data_dir)
    return ()


def _copy_private_file(source: Path, target: Path) -> bool:
    if not source.is_file() or source.is_symlink():
        return False
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    shutil.copyfile(source, target)
    target.chmod(0o600)
    return True


def _write_private_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.chmod(0o600)
    os.replace(temporary, path)


def gemini_admin_policy_path(job_home: str | Path) -> Path:
    return Path(job_home) / GEMINI_ADMIN_POLICY_RELATIVE


def write_gemini_runner_config(job_home: Path) -> None:
    """Write the Gemini settings and admin policy for a job home (no credentials)."""

    _write_private_text(job_home / GEMINI_SETTINGS_RELATIVE, json.dumps(GEMINI_USER_SETTINGS, indent=2) + "\n")
    _write_private_text(gemini_admin_policy_path(job_home), scan_isolation.GEMINI_SCAN_ADMIN_POLICY)


def _cursor_cli_config(source_home: Path | None) -> dict[str, Any]:
    config: dict[str, Any] = {}
    source = source_home / CURSOR_CLI_CONFIG if source_home is not None else None
    if source is not None and source.is_file() and not source.is_symlink():
        try:
            loaded = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            loaded = None
        if isinstance(loaded, dict):
            config = loaded
    permissions = config.get("permissions") if isinstance(config.get("permissions"), dict) else {}
    deny = [str(rule) for rule in permissions.get("deny") or [] if isinstance(rule, str)]
    for rule in CURSOR_DENIED_PERMISSIONS:
        if rule not in deny:
            deny.append(rule)
    allow = [
        str(rule)
        for rule in permissions.get("allow") or []
        if isinstance(rule, str) and not rule.startswith(("Write(", "WebFetch(", "Mcp("))
    ]
    config["permissions"] = {"allow": allow, "deny": deny}
    config.setdefault("version", 1)
    return config


def prepare_job_home(
    provider: str, source_home: str | Path | None, job_home: str | Path, *, data_dir: str | None = None
) -> list[str]:
    """Copy one login's credential files into a job home and write the runner config.

    Returns the relative credential files that were copied. Nothing else from the
    login folder (history, settings, extensions, MCP servers) is carried over.
    """

    target = Path(job_home)
    source = Path(source_home) if source_home else None
    copied: list[str] = []
    if source is not None:
        for name in credential_files(provider, data_dir):
            if _copy_private_file(source / name, target / name):
                copied.append(name)
    if provider == GEMINI_PROVIDER:
        write_gemini_runner_config(target)
    elif provider == CURSOR_PROVIDER:
        _write_private_text(target / CURSOR_CLI_CONFIG, json.dumps(_cursor_cli_config(source), indent=2) + "\n")
    return copied


def has_login_material(provider: str, home: str | Path | None, *, data_dir: str | None = None) -> bool:
    if not home:
        return False
    root = Path(home)
    if provider == GEMINI_PROVIDER:
        required = GEMINI_REQUIRED_CREDENTIAL_FILES
        return all((root / name).is_file() and not (root / name).is_symlink() for name in required)
    if provider == CURSOR_PROVIDER:
        return any(
            (root / name).is_file() and not (root / name).is_symlink() for name in cursor_credential_files(data_dir)
        )
    return False


def account_info(provider: str, home: str | None) -> dict[str, str | None]:
    """Account email for attribution; never a token."""

    if not home:
        return {}
    root = Path(home)
    email = None
    if provider == GEMINI_PROVIDER:
        try:
            payload = json.loads((root / GEMINI_ACCOUNTS_FILE).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            payload = None
        if isinstance(payload, dict) and isinstance(payload.get("active"), str):
            email = payload["active"].strip()[:254] or None
    elif provider == CURSOR_PROVIDER:
        try:
            payload = json.loads((root / CURSOR_CLI_CONFIG).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            payload = None
        auth_info = payload.get("authInfo") if isinstance(payload, dict) else None
        if isinstance(auth_info, dict) and isinstance(auth_info.get("email"), str):
            email = auth_info["email"].strip()[:254] or None
    return {"id": f"{provider}:{root.name}", "email": email}


# ---------------------------------------------------------------------------
# Error mapping
# ---------------------------------------------------------------------------

_GEMINI_SAFETY_RE = re.compile(
    r"due to safety settings|safety_blocked|response was blocked|prohibited_content|image_safety|"
    r"finish_?reason[\"']?\s*[:=]\s*[\"']?(?:safety|blocklist|prohibited_content|spii)\b"
)
_AUTH_SIGNALS = {
    GEMINI_PROVIDER: (
        "manual authorization is required",
        "authentication consent could not be obtained",
        "please run gemini cli in an interactive terminal",
        "invalid_grant",
        "token has been expired or revoked",
        "unauthenticated",
        "please set an auth method",
        "failed to login",
        "login required",
    ),
    CURSOR_PROVIDER: (
        "not authenticated",
        "authentication required",
        "unauthenticated",
        "please log in",
        "please login",
        "cursor-agent login",
        "agent login",
        "session expired",
    ),
}
_ACCOUNT_LIMIT_SIGNALS = {
    GEMINI_PROVIDER: (
        "exhausted your daily quota",
        "quota will reset after",
        "usage limit reached",
        "reached your daily",
        "quota_exhausted",
        "daily limit",
    ),
    CURSOR_PROVIDER: (
        "usage limit",
        "hit your limit",
        "spend limit",
        "spending limit",
        "out of requests",
        "upgrade your plan",
    ),
}
_GEMINI_CAPACITY_SIGNALS = ("model_capacity_exhausted", "model_capacity_exceeded", "exhausted your capacity")
_RESET_AFTER_RE = re.compile(r"reset after\s+(?:(\d+)h)?\s*(?:(\d+)m)?\s*(?:(\d+(?:\.\d+)?)s)?", re.IGNORECASE)


def harness_provider(harness: str | None) -> str | None:
    if harness == GEMINI_HARNESS:
        return GEMINI_PROVIDER
    if harness == CURSOR_HARNESS:
        return CURSOR_PROVIDER
    return None


def classify_output(output: str, harness: str | None) -> str | None:
    """A ``HarnessError`` code for a recognised Gemini/Cursor answer, else ``None``.

    Only consulted for these harnesses; ``None`` keeps the shared classifier's
    answer, so an unrecognised failure stays a generic (failed) code.
    """

    provider = harness_provider(harness)
    if provider is None:
        return None
    normalized = (output or "").lower()
    if provider == GEMINI_PROVIDER and _GEMINI_SAFETY_RE.search(normalized):
        return "cyber_safety_blocked"
    if any(signal in normalized for signal in _AUTH_SIGNALS[provider]):
        return "auth_failed"
    if any(signal in normalized for signal in _ACCOUNT_LIMIT_SIGNALS[provider]):
        return "account_quota_limited"
    if provider == GEMINI_PROVIDER and any(signal in normalized for signal in _GEMINI_CAPACITY_SIGNALS):
        return "model_capacity"
    return None


def retry_after_seconds(output: str) -> float | None:
    match = _RESET_AFTER_RE.search(output or "")
    if not match or not any(match.groups()):
        return None
    hours, minutes, seconds = (float(value) if value else 0.0 for value in match.groups())
    return hours * 3600 + minutes * 60 + seconds


# ---------------------------------------------------------------------------
# Output parsing
# ---------------------------------------------------------------------------


def gemini_usage(stats: Any) -> dict[str, Any] | None:
    """Token counts from Gemini CLI ``stats`` in the engine's usage keys."""

    if not isinstance(stats, Mapping):
        return None
    models = stats.get("models")
    if not isinstance(models, Mapping):
        return None
    totals = {"input_tokens": 0, "output_tokens": 0, "cached_input_tokens": 0, "reasoning_output_tokens": 0}
    total_tokens = 0
    seen = False
    for metrics in models.values():
        tokens = metrics.get("tokens") if isinstance(metrics, Mapping) else None
        if not isinstance(tokens, Mapping):
            continue
        seen = True

        def number(key: str, values: Mapping[str, Any] = tokens) -> int:
            value = values.get(key)
            return int(value) if isinstance(value, int | float) and not isinstance(value, bool) else 0

        totals["input_tokens"] += number("prompt") or number("input")
        totals["output_tokens"] += number("candidates")
        totals["cached_input_tokens"] += number("cached")
        totals["reasoning_output_tokens"] += number("thoughts")
        total_tokens += number("total")
    if not seen:
        return None
    return {**totals, "total_tokens": total_tokens, "models": sorted(str(name) for name in models)}


def parse_gemini_json(stdout: str) -> tuple[str | None, dict[str, Any] | None, str | None]:
    """``(response, usage, error_text)`` from ``gemini --output-format json``."""

    text = (stdout or "").strip()
    start = text.find("{")
    if start < 0:
        return None, None, None
    try:
        wrapper = json.loads(text[start:])
    except json.JSONDecodeError:
        return None, None, None
    if not isinstance(wrapper, dict):
        return None, None, None
    usage = gemini_usage(wrapper.get("stats"))
    error = wrapper.get("error")
    error_text = json.dumps(error, sort_keys=True) if isinstance(error, dict) and error else None
    response = wrapper.get("response")
    return (response if isinstance(response, str) else None), usage, error_text


# ---------------------------------------------------------------------------
# Model catalogs
# ---------------------------------------------------------------------------


def static_catalog(provider: str, *, data_dir: str | None = None) -> tuple[list[dict[str, Any]], str]:
    """Catalog entries for ``model_catalog.normalize_catalog_models``."""

    setting = MODEL_SETTINGS.get(provider)
    raw = runtime_value(setting, "", data_dir=data_dir) if setting else ""
    configured = [part.strip() for part in (raw or "").split(",") if _MODEL_ID_RE.match(part.strip())]
    declared = [(model, model) for model in configured] if configured else list(STATIC_MODELS.get(provider, ()))
    entries = [
        {"model": model, "displayName": label, "supportedReasoningEfforts": ["default"], "isDefault": index == 0}
        for index, (model, label) in enumerate(declared)
    ]
    return entries, (entries[0]["model"] if entries else "")


def configured_catalog_providers(data_dir: str | None = None) -> list[str]:
    return [provider for provider in SUBSCRIPTION_PROVIDERS if configured_homes(provider, data_dir=data_dir)]


def static_catalogs(*, data_dir: str | None = None) -> dict[str, list[dict[str, Any]]]:
    """Declared catalogs for every subscription provider that has a configured login."""

    return {
        provider: static_catalog(provider, data_dir=data_dir)[0] for provider in configured_catalog_providers(data_dir)
    }


def write_gemini_system_settings(path: str | Path) -> None:
    """Install the runner settings as root-owned Gemini CLI system settings (image build)."""

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.parent.chmod(0o755)
    target.write_text(json.dumps(GEMINI_USER_SETTINGS, indent=2) + "\n", encoding="utf-8")
    target.chmod(0o644)


if __name__ == "__main__":  # pragma: no cover - image build helper
    import sys

    if len(sys.argv) == 3 and sys.argv[1] == "--write-gemini-system-settings":
        write_gemini_system_settings(sys.argv[2])
    else:
        raise SystemExit(
            "usage: python -m open_kritt_engine.subscription_providers --write-gemini-system-settings PATH"
        )
