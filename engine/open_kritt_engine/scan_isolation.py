"""Operator-controlled isolation for tool-enabled scan runners.

Two independent controls are implemented here so that the hooks in
``harnesses.py`` stay small:

* **Scan web tools off switch** (runtime setting ``ENGINE_DISABLE_SCAN_WEB_TOOLS``,
  UI key ``disableScanWebTools``). When enabled, every tool-enabled harness
  invocation must carry a verified CLI configuration that removes the agent's
  built-in web lookup tools. Harnesses without such a configuration refuse to
  start (fail closed).
* **Egress allowlist proxy mode** (environment ``ENGINE_SCAN_EGRESS_MODE``).
  In ``proxy`` mode each per-job Docker network is created ``--internal`` and
  the only reachable peer is the allowlisting CONNECT proxy
  (:mod:`open_kritt_engine.egress_proxy`), which the engine attaches to the
  job network for the lifetime of the runner.
* **Per-provider egress policies** (environment
  ``ENGINE_SCAN_EGRESS_PROVIDER_PROXIES``, for example
  ``codex=open-kritt-egress-proxy-codex,claude=open-kritt-egress-proxy-claude``).
  Each runner is labelled with the model provider it calls, and only that
  provider's proxy container, with its own allowlist, is attached to the job
  network. A provider without an entry uses the default proxy container. The
  proxy is always reached under the same alias, so runner commands do not
  change.

Defaults (``ENGINE_DISABLE_SCAN_WEB_TOOLS=false``, ``ENGINE_SCAN_EGRESS_MODE=open``)
keep the historical behaviour: runner commands and Docker calls are unchanged.

Nothing in this module reads or returns credentials; the proxy URL must not
carry userinfo and is rejected when it does.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .runtime_config import runtime_value, switch_value_enabled

DISABLE_SCAN_WEB_TOOLS_ENV = "ENGINE_DISABLE_SCAN_WEB_TOOLS"
SCAN_EGRESS_MODE_ENV = "ENGINE_SCAN_EGRESS_MODE"
SCAN_EGRESS_PROXY_CONTAINER_ENV = "ENGINE_SCAN_EGRESS_PROXY_CONTAINER"
SCAN_EGRESS_PROXY_URL_ENV = "ENGINE_SCAN_EGRESS_PROXY_URL"
SCAN_EGRESS_PROVIDER_PROXIES_ENV = "ENGINE_SCAN_EGRESS_PROVIDER_PROXIES"
EGRESS_POLICY_LABEL_KEY = "open-kritt.egress-policy"
DEFAULT_EGRESS_POLICY = "default"

EGRESS_MODE_OPEN = "open"
EGRESS_MODE_PROXY = "proxy"
EGRESS_MODES = (EGRESS_MODE_OPEN, EGRESS_MODE_PROXY)
DEFAULT_EGRESS_PROXY_CONTAINER = "open-kritt-egress-proxy"
DEFAULT_EGRESS_PROXY_URL = "http://open-kritt-egress-proxy:3128"
SCAN_EGRESS_LABEL = "open-kritt.scan-egress=proxy"

_CONTAINER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_POLICY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

# Claude Code: ``--disallowedTools`` removes the named built-in tools from the
# model's tool list, and the removal holds together with
# ``--dangerously-skip-permissions``/``--tools default`` (verified against the
# pinned CLI's ``system/init`` tool list). ``--strict-mcp-config`` stops MCP
# servers declared by the scanned repository or the job home from adding
# their own lookup tools.
CLAUDE_WEB_TOOLS = ("WebFetch", "WebSearch")
CLAUDE_WEB_TOOL_DISABLE_ARGS = ("--disallowedTools", ",".join(CLAUDE_WEB_TOOLS), "--strict-mcp-config")

# Codex: ``web_search="disabled"`` removes the native Responses ``web_search``
# tool. Without it, a bypass-sandbox session still offers live web search
# even when ``--search`` is omitted, so omitting ``--search`` alone is not
# enough. The browser, app-connector and computer-use features come from the
# tool-free generation feature list (``TOOL_FREE_CODEX_DISABLED_FEATURES``);
# scans keep only the execution features they need to inspect the workspace.
CODEX_WEB_SEARCH_DISABLED_CONFIG = 'web_search="disabled"'
CODEX_SCAN_REQUIRED_FEATURES = frozenset({"shell_tool", "unified_exec", "multi_agent"})

# Gemini CLI: an admin-tier policy (the highest tier; ``--admin-policy`` files
# need no root ownership) allows only the read-only file tools and denies every
# other built-in tool, MCP tool and subagent. A tool denied by a global rule is
# removed from the model's tool list, so ``web_fetch`` and ``google_web_search``
# are never offered. The gate below compares the policy file named on the
# command line byte for byte with this text before a runner is started.
GEMINI_READ_ONLY_TOOLS = (
    "read_file",
    "read_many_files",
    "glob",
    "grep_search",
    "search_file_content",
    "list_directory",
)
GEMINI_SCAN_ADMIN_POLICY = (
    "# Open-Kritt scan runner policy (generated; do not edit).\n"
    "# Read-only repository tools only: no shell, writes, web, MCP or subagents.\n"
    "[[rule]]\n"
    "toolName = [" + ", ".join(f'"{tool}"' for tool in GEMINI_READ_ONLY_TOOLS) + "]\n"
    'decision = "allow"\n'
    "priority = 999\n"
    "\n"
    "[[rule]]\n"
    'toolName = "*"\n'
    'mcpName = "*"\n'
    'decision = "deny"\n'
    "priority = 999\n"
    'denyMessage = "MCP tools are disabled for Open-Kritt scans."\n'
    "\n"
    "[[rule]]\n"
    'toolName = "*"\n'
    'decision = "deny"\n'
    "priority = 1\n"
    'denyMessage = "Only read-only repository tools are available in Open-Kritt scans."\n'
)
# Gemini options that would widen the tool surface or trust beyond the policy.
GEMINI_FORBIDDEN_OPTIONS = frozenset(
    {
        "-y",
        "--yolo",
        "--allowed-tools",
        "--allowed-mcp-server-names",
        "-e",
        "--extensions",
        "--policy",
        "--include-directories",
        "-s",
        "--sandbox",
        "--skip-trust",
        "-i",
        "--prompt-interactive",
        "--acp",
        "--experimental-acp",
        "-r",
        "--resume",
        "--session-file",
        "-w",
        "--worktree",
    }
)

WEB_TOOLS_VERIFIED_HARNESSES = ("claude-code", "codex", "gemini-cli")


@dataclass(frozen=True)
class EgressSettings:
    mode: str
    container: str
    url: str
    proxy_host: str
    error: str | None = None
    # Model provider -> proxy container with that provider's allowlist.
    provider_proxies: tuple[tuple[str, str], ...] = ()

    def container_for(self, policy: str | None) -> str:
        """The proxy container for a runner's egress policy (the default container when unmapped)."""

        return dict(self.provider_proxies).get(normalize_egress_policy(policy), self.container)

    def proxy_containers(self) -> list[str]:
        """Every configured proxy container, default first, without duplicates."""

        containers = [self.container, *(container for _policy, container in self.provider_proxies)]
        return [name for index, name in enumerate(containers) if name and name not in containers[:index]]


def normalize_egress_policy(value: str | None) -> str:
    policy = str(value or "").strip().lower()
    return policy if _POLICY_NAME_RE.match(policy) else DEFAULT_EGRESS_POLICY


def _parse_provider_proxies(raw: str) -> tuple[tuple[tuple[str, str], ...], str | None]:
    """Parse ``provider=container`` pairs separated by commas or whitespace."""

    pairs: dict[str, str] = {}
    for entry in re.split(r"[\s,]+", raw.strip()):
        if not entry:
            continue
        provider, separator, container = entry.partition("=")
        provider = provider.strip().lower()
        container = container.strip()
        if not separator or not _POLICY_NAME_RE.match(provider) or provider == DEFAULT_EGRESS_POLICY:
            return (), f"{SCAN_EGRESS_PROVIDER_PROXIES_ENV} entries must look like provider=container."
        if not _CONTAINER_NAME_RE.match(container):
            return (), f"{SCAN_EGRESS_PROVIDER_PROXIES_ENV} names an invalid Docker container for '{provider}'."
        if provider in pairs and pairs[provider] != container:
            return (), f"{SCAN_EGRESS_PROVIDER_PROXIES_ENV} maps '{provider}' to more than one container."
        pairs[provider] = container
    return tuple(sorted(pairs.items())), None


def _configuration_error(message: str, *, harness: str | None = None):
    # harnesses.py imports this module; import lazily to avoid a cycle.
    from .harnesses import HarnessError

    return HarnessError(message, code="configuration_error", public_message=message, harness=harness)


def _runtime_data_dir(data_dir: str | None) -> str | None:
    return data_dir if data_dir is not None else os.getenv("ENGINE_DATA_DIR")


# --------------------------------------------------------------------------
# Scan web tools off switch
# --------------------------------------------------------------------------


def scan_web_tools_disabled(data_dir: str | None = None) -> bool:
    """Return whether tool-enabled scan runners must run without web lookups.

    Reads the live runtime config first and falls back to the environment, like
    the other runtime settings. Unset or empty values keep the default
    (``False``). Unrecognized values fail closed and disable web tools.
    """

    try:
        raw = runtime_value(DISABLE_SCAN_WEB_TOOLS_ENV, None, data_dir=_runtime_data_dir(data_dir))
    except OSError:
        raw = os.getenv(DISABLE_SCAN_WEB_TOOLS_ENV)
    return switch_value_enabled(raw)


def claude_scan_web_tool_args(data_dir: str | None = None) -> list[str]:
    """Extra Claude Code arguments for a tool-enabled scan runner."""

    return list(CLAUDE_WEB_TOOL_DISABLE_ARGS) if scan_web_tools_disabled(data_dir) else []


def codex_web_tool_disable_args(tool_free_disabled_features: tuple[str, ...] | list[str]) -> list[str]:
    """Codex arguments that remove web search and web-capable optional tools."""

    args = ["-c", CODEX_WEB_SEARCH_DISABLED_CONFIG]
    for feature in tool_free_disabled_features:
        if feature not in CODEX_SCAN_REQUIRED_FEATURES:
            args.extend(["--disable", feature])
    return args


def refuse_unsupported_web_tools_harness(harness: str, data_dir: str | None = None) -> None:
    """Fail closed for a harness that cannot provably remove its web tools."""

    if scan_web_tools_disabled(data_dir):
        raise _web_tools_unsupported_error(harness)


def _web_tools_unsupported_error(harness: str):
    return _configuration_error(
        "Scan web tools are disabled (Settings > Disable scan web tools, ENGINE_DISABLE_SCAN_WEB_TOOLS), "
        f"but the {harness} harness cannot provably remove its web lookup tools, so this job was not started. "
        "Choose the Claude Code or Codex harness for this scan, or turn the setting off.",
        harness=harness,
    )


_RUNNER_EXECUTABLES = {
    "codex": "codex",
    "claude": "claude-code",
    "grok": "grok-build",
    "cursor-agent": "cursor",
    "agent": "cursor",
    "gemini": "gemini-cli",
}


def _runner_harness(cmd: list[str]) -> str:
    executable = Path(str(cmd[0])).name if cmd else "unknown"
    return _RUNNER_EXECUTABLES.get(executable, executable)


def _option_values(cmd: list[str], option: str) -> list[str]:
    return [str(cmd[index + 1]) for index, part in enumerate(cmd[:-1]) if part == option]


def _claude_command_disables_web_tools(cmd: list[str]) -> bool:
    denied: set[str] = set()
    for value in _option_values(cmd, "--disallowedTools") + _option_values(cmd, "--disallowed-tools"):
        denied.update(item for item in re.split(r"[\s,]+", value) if item)
    return set(CLAUDE_WEB_TOOLS) <= denied and "--strict-mcp-config" in cmd


def _codex_command_disables_web_tools(cmd: list[str], required_disabled_features: tuple[str, ...]) -> bool:
    if "--search" in cmd:
        return False
    configs = _option_values(cmd, "-c") + _option_values(cmd, "--config")
    if CODEX_WEB_SEARCH_DISABLED_CONFIG not in configs:
        return False
    disabled = set(_option_values(cmd, "--disable"))
    return all(feature in disabled for feature in required_disabled_features)


def gemini_command_restricts_tools(cmd: list[str]) -> bool:
    """Whether a Gemini command runs only under the canonical read-only admin policy."""

    if any(str(part).split("=", 1)[0] in GEMINI_FORBIDDEN_OPTIONS for part in cmd[1:]):
        return False
    if _option_values(cmd, "--approval-mode") != ["default"]:
        return False
    policies = _option_values(cmd, "--admin-policy")
    if len(policies) != 1:
        return False
    policy = Path(policies[0])
    try:
        if policy.is_symlink() or not policy.is_file():
            return False
        return policy.read_text(encoding="utf-8") == GEMINI_SCAN_ADMIN_POLICY
    except (OSError, UnicodeDecodeError):
        return False


def enforce_scan_runner_web_tools(
    cmd: list[str],
    *,
    tool_free_disabled_features: tuple[str, ...] = (),
    data_dir: str | None = None,
) -> None:
    """Refuse to wrap a tool-enabled runner whose command keeps web tools.

    This is the last gate before a runner container is built, so a harness
    that forgets its own hook still fails closed.
    """

    if not scan_web_tools_disabled(data_dir):
        return
    harness = _runner_harness(cmd)
    if harness == "claude-code" and _claude_command_disables_web_tools(cmd):
        return
    required = tuple(feature for feature in tool_free_disabled_features if feature not in CODEX_SCAN_REQUIRED_FEATURES)
    if harness == "codex" and _codex_command_disables_web_tools(cmd, required):
        return
    if harness == "gemini-cli" and gemini_command_restricts_tools(cmd):
        return
    if harness in WEB_TOOLS_VERIFIED_HARNESSES:
        raise _configuration_error(
            f"Scan web tools are disabled, but the {harness} runner command does not remove them; "
            "the job was not started.",
            harness=harness,
        )
    raise _web_tools_unsupported_error(harness)


# --------------------------------------------------------------------------
# Egress allowlist proxy mode
# --------------------------------------------------------------------------


def _valid_dns_name(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    if labels[-1].isdigit():
        return False
    return all(_DNS_LABEL_RE.match(label) for label in labels)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _normalized_proxy_url(raw: str) -> tuple[str, str]:
    """Return ``(url, host)`` for a credential-free ``http://host:port`` proxy URL."""

    try:
        parts = urlsplit(raw.strip())
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"{SCAN_EGRESS_PROXY_URL_ENV} is not a valid URL") from exc
    if parts.scheme.lower() != "http":
        raise ValueError(f"{SCAN_EGRESS_PROXY_URL_ENV} must use http:// (the proxy tunnels TLS with CONNECT)")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError(f"{SCAN_EGRESS_PROXY_URL_ENV} must not contain credentials")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError(f"{SCAN_EGRESS_PROXY_URL_ENV} must be http://<host>:<port> without a path or query")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host or _is_ip_literal(host) or not _valid_dns_name(host):
        raise ValueError(f"{SCAN_EGRESS_PROXY_URL_ENV} must name the proxy by a DNS host name, not an IP address")
    if port is None:
        raise ValueError(f"{SCAN_EGRESS_PROXY_URL_ENV} must include an explicit port, for example :3128")
    return f"http://{host}:{port}", host


def _redacted_url(raw: str) -> str | None:
    try:
        parts = urlsplit(raw.strip())
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname or ""
    if not parts.scheme or not host:
        return None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return f"{parts.scheme}://{netloc}"


def read_scan_egress_settings() -> EgressSettings:
    """Parse the egress environment without raising; ``error`` explains a bad value."""

    mode = (os.getenv(SCAN_EGRESS_MODE_ENV) or "").strip().lower() or EGRESS_MODE_OPEN
    container = (os.getenv(SCAN_EGRESS_PROXY_CONTAINER_ENV) or "").strip() or DEFAULT_EGRESS_PROXY_CONTAINER
    raw_url = (os.getenv(SCAN_EGRESS_PROXY_URL_ENV) or "").strip() or DEFAULT_EGRESS_PROXY_URL
    if mode not in EGRESS_MODES:
        return EgressSettings(
            mode=mode,
            container=container,
            url=_redacted_url(raw_url) or "",
            proxy_host="",
            error=f"{SCAN_EGRESS_MODE_ENV} must be 'open' or 'proxy'.",
        )
    if mode == EGRESS_MODE_OPEN:
        return EgressSettings(mode=mode, container=container, url=_redacted_url(raw_url) or "", proxy_host="")
    if not _CONTAINER_NAME_RE.match(container):
        return EgressSettings(
            mode=mode,
            container="",
            url=_redacted_url(raw_url) or "",
            proxy_host="",
            error=f"{SCAN_EGRESS_PROXY_CONTAINER_ENV} is not a valid Docker container name.",
        )
    try:
        url, host = _normalized_proxy_url(raw_url)
    except ValueError as exc:
        return EgressSettings(
            mode=mode, container=container, url=_redacted_url(raw_url) or "", proxy_host="", error=str(exc)
        )
    provider_proxies, error = _parse_provider_proxies(os.getenv(SCAN_EGRESS_PROVIDER_PROXIES_ENV) or "")
    if error:
        return EgressSettings(mode=mode, container=container, url=url, proxy_host=host, error=error)
    return EgressSettings(mode=mode, container=container, url=url, proxy_host=host, provider_proxies=provider_proxies)


def scan_egress_settings() -> EgressSettings:
    """Return validated egress settings or raise a ``configuration_error``."""

    settings = read_scan_egress_settings()
    if settings.error:
        raise _configuration_error(
            f"Scan egress isolation is misconfigured: {settings.error} No scan runner was started."
        )
    return settings


def scan_runner_egress_docker_args(policy: str | None = None) -> list[str]:
    """``docker run`` arguments that route a runner through the egress proxy.

    ``policy`` is the model provider the runner calls. It is recorded as a
    label, from which the sandbox setup picks that provider's proxy container.
    """

    settings = scan_egress_settings()
    if settings.mode != EGRESS_MODE_PROXY:
        return []
    args = ["--label", SCAN_EGRESS_LABEL, "--label", f"{EGRESS_POLICY_LABEL_KEY}={normalize_egress_policy(policy)}"]
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        args.extend(["--env", f"{key}={settings.url}"])
    for key in ("NO_PROXY", "no_proxy"):
        args.extend(["--env", f"{key}="])
    return args


def require_provider_egress_proxy(policy: str, *, harness: str | None = None) -> None:
    """Fail closed when proxy egress mode has no dedicated proxy for ``policy``.

    The default proxy's allowlist belongs to another provider, so a runner for
    a subscription login must never fall back to it.
    """

    settings = scan_egress_settings()
    if settings.mode != EGRESS_MODE_PROXY:
        return
    normalized = normalize_egress_policy(policy)
    if normalized in dict(settings.provider_proxies):
        return
    raise _configuration_error(
        f"Scan egress proxy mode is enabled, but no egress proxy is mapped for '{normalized}' runners in "
        f"{SCAN_EGRESS_PROVIDER_PROXIES_ENV}, so no runner was started. Start the "
        f"egress-proxy-{normalized} service and map {normalized}=<container>.",
        harness=harness,
    )


def scan_network_create_args() -> list[str]:
    """Extra ``docker network create`` arguments for a per-job scan network."""

    settings = scan_egress_settings()
    if settings.mode != EGRESS_MODE_PROXY:
        return []
    return ["--internal", "--label", SCAN_EGRESS_LABEL]


ControlRunner = Callable[[list[str]], Any]


def runner_egress_policy(cmd: list[str]) -> str | None:
    """The egress policy label of a ``docker run`` command, if it has one."""

    prefix = f"{EGRESS_POLICY_LABEL_KEY}="
    for index, part in enumerate(cmd[:-1]):
        if part == "--label" and str(cmd[index + 1]).startswith(prefix):
            return str(cmd[index + 1])[len(prefix) :]
    return None


def attach_egress_proxy(docker: str, network: str, *, run: ControlRunner, policy: str | None = None) -> None:
    """Connect the runner's egress proxy to a freshly created internal job network.

    Only the proxy for the runner's ``policy`` (its model provider) is
    attached, always under the proxy URL's host name. On failure the network is
    removed and the job fails closed.
    """

    settings = scan_egress_settings()
    if settings.mode != EGRESS_MODE_PROXY:
        return
    container = settings.container_for(policy)
    connected = run([docker, "network", "connect", "--alias", settings.proxy_host, network, container])
    if getattr(connected, "returncode", 1) == 0:
        return
    run([docker, "network", "rm", network])
    if container != settings.container:
        raise _configuration_error(
            f"Scan egress proxy mode is enabled, but the egress proxy container '{container}' for "
            f"'{normalize_egress_policy(policy)}' runners could not be attached to the scan network, so no runner "
            f"was started. Start that proxy and confirm {SCAN_EGRESS_PROVIDER_PROXIES_ENV} matches its container name."
        )
    raise _configuration_error(
        f"Scan egress proxy mode is enabled, but the egress proxy container '{settings.container}' could not be "
        "attached to the scan network, so no runner was started. Start it with "
        "`docker compose --profile egress-proxy up -d egress-proxy` and confirm "
        f"{SCAN_EGRESS_PROXY_CONTAINER_ENV} matches its container name."
    )


def remove_scan_network(docker: str, network: str, *, run: ControlRunner, recover_stale_proxy: bool = False):
    """Remove a per-job network, detaching the egress proxies first in proxy mode.

    Every configured proxy container is detached, whichever one the runner
    used. ``recover_stale_proxy`` retries a failed removal after detaching the
    configured proxies, for networks left behind by an earlier proxy-mode engine.
    """

    settings = read_scan_egress_settings()
    proxy_containers = [name for name in settings.proxy_containers() if _CONTAINER_NAME_RE.match(name)]
    if settings.mode == EGRESS_MODE_PROXY and proxy_containers:
        for container in proxy_containers:
            run([docker, "network", "disconnect", "-f", network, container])
        return run([docker, "network", "rm", network])
    removed = run([docker, "network", "rm", network])
    if recover_stale_proxy and proxy_containers and getattr(removed, "returncode", 0) != 0:
        for container in proxy_containers:
            run([docker, "network", "disconnect", "-f", network, container])
        removed = run([docker, "network", "rm", network])
    return removed


# --------------------------------------------------------------------------
# Audit profile
# --------------------------------------------------------------------------


def scan_isolation_profile(data_dir: str | None = None) -> dict[str, Any]:
    """Describe the isolation applied to future tool-enabled jobs.

    Safe for audit records: it never contains credentials and never raises for
    a misconfiguration (``egress_mode`` is then ``"invalid"``).
    """

    settings = read_scan_egress_settings()
    egress_mode = "invalid" if settings.error else settings.mode
    egress_proxy = None
    if egress_mode != EGRESS_MODE_OPEN:
        egress_proxy = {"container": settings.container or None, "url": settings.url or None}
        if settings.provider_proxies:
            egress_proxy["provider_containers"] = dict(settings.provider_proxies)
    return {
        "web_tools": "disabled" if scan_web_tools_disabled(data_dir) else "enabled",
        "egress_mode": egress_mode,
        "egress_proxy": egress_proxy,
    }
