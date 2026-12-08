"""Append-only, best-effort audit trail for engine model jobs.

Every model attempt of a workflow step or post-processing job records small
JSON events in ``workflows.job_audit_events``: which model and harness ran,
a hash of the prompt (never the prompt itself), how the attempt ended, token
usage including web-tool counters, a summary of the tools the agent used and
why an attempt was rejected. Recording is strictly best effort: a database
failure is logged and the job continues.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, is_dataclass
from typing import Any
from urllib.parse import urlsplit

from .job_transcripts import (
    looks_high_entropy,
    persist_job_transcript,
    redact_secrets,
    secret_values_from_env,
    transcripts_enabled,
)
from .output_feedback import (
    prompt_with_validation_feedback,
    sanitize_feedback_message,
    validation_feedback_errors,
)
from .schema import OutputValidationError

LOGGER = logging.getLogger("open_kritt_engine.job_audit")

EVENT_ATTEMPT_STARTED = "attempt_started"
EVENT_ATTEMPT_FINISHED = "attempt_finished"
EVENT_RETRY_FEEDBACK_APPLIED = "retry_feedback_applied"
EVENT_JOB_FINISHED = "job_finished"

JOB_KIND_STEP = "step"
JOB_KIND_DEDUPE = "dedupe"
JOB_KIND_RANKER = "ranker"
JOB_KIND_POST_SCRIPT = "post_script"
_POST_PROCESS_JOB_KINDS = {
    "dedupe": JOB_KIND_DEDUPE,
    "ranker": JOB_KIND_RANKER,
    "post_script": JOB_KIND_POST_SCRIPT,
    "supplemental_post_script": JOB_KIND_POST_SCRIPT,
}

_IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_PAYLOAD_STRING_CHARS = 2000
MAX_PAYLOAD_ITEMS = 100
MAX_PAYLOAD_DEPTH = 6
MAX_ERROR_MESSAGE_CHARS = 1000
MAX_VALIDATION_ERRORS = 20
MAX_TOOL_NAMES = 100
MAX_TOOL_NAME_CHARS = 64
MAX_URLS = 50
MAX_URL_PATH_CHARS = 200

WEB_TOOL_NAMES = frozenset({"webfetch", "websearch", "web_search", "web_fetch", "web_search_call"})
_URL_RE = re.compile(r"https?://[^\s\"'<>`\\)\]}]+", re.I)
_URL_SECRET_SEGMENT_MIN_CHARS = 24
_NETWORK_COMMAND_RE = re.compile(
    r"(?:^|[\s;&|(`'\"])(?:curl|wget|nc|ncat|telnet|http|https|lynx|aria2c)(?:\s|$)|https?://", re.I
)
_COMMAND_INPUT_KEYS = ("command", "cmd", "script")
_REFUSAL_TEXT_RE = re.compile(
    r"\b(?:I\s+(?:can(?:no|')t|cannot|won't|will\s+not|am\s+not\s+able\s+to|'m\s+not\s+able\s+to|am\s+unable\s+to|"
    r"'m\s+unable\s+to)\s+(?:help|assist|comply|provide|continue|do\s+that))",
    re.I,
)

_USAGE_NUMBER_KEYS = (
    "input_tokens",
    "output_tokens",
    "cache_creation_input_tokens",
    "cache_read_input_tokens",
    "cached_input_tokens",
    "reasoning_output_tokens",
    "total_tokens",
)


def post_process_job_kind(kind: str | None) -> str:
    """Map a post-processing metadata kind to its audit ``job_kind``."""

    return _POST_PROCESS_JOB_KINDS.get(str(kind or ""), _identifier(kind, "post_process"))


def _identifier(value: Any, fallback: str) -> str:
    text = str(value or "").strip().lower()
    return text if _IDENTIFIER_RE.fullmatch(text) else fallback


def prompt_sha256(prompt: str | None) -> str:
    return hashlib.sha256((prompt or "").encode("utf-8", errors="replace")).hexdigest()


# ---------------------------------------------------------------------------
# Payload sanitization
# ---------------------------------------------------------------------------


def _sanitize_value(value: Any, *, secret_values: Iterable[str], depth: int = 0) -> Any:
    if depth > MAX_PAYLOAD_DEPTH:
        return "[truncated]"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        text = value.replace("\x00", "")
        text = redact_secrets(text, secret_values=secret_values)
        if len(text) > MAX_PAYLOAD_STRING_CHARS:
            text = text[: MAX_PAYLOAD_STRING_CHARS - 3] + "..."
        return text
    if is_dataclass(value) and not isinstance(value, type):
        value = asdict(value)
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_PAYLOAD_ITEMS:
                sanitized["_truncated_keys"] = len(value) - MAX_PAYLOAD_ITEMS
                break
            name = str(key).replace("\x00", "")[: MAX_TOOL_NAME_CHARS * 2]
            sanitized[name] = _sanitize_value(item, secret_values=secret_values, depth=depth + 1)
        return sanitized
    if isinstance(value, list | tuple | set | frozenset):
        items = list(value)
        sanitized_items = [
            _sanitize_value(item, secret_values=secret_values, depth=depth + 1) for item in items[:MAX_PAYLOAD_ITEMS]
        ]
        if len(items) > MAX_PAYLOAD_ITEMS:
            sanitized_items.append(f"[{len(items) - MAX_PAYLOAD_ITEMS} more items truncated]")
        return sanitized_items
    return _sanitize_value(str(value), secret_values=secret_values, depth=depth + 1)


def sanitize_audit_payload(payload: Mapping[str, Any] | None, *, secret_values: Iterable[str] = ()) -> dict[str, Any]:
    """Make ``payload`` JSON-safe, bounded and free of known secrets."""

    secret_values = tuple(secret_values)
    sanitized = _sanitize_value(dict(payload or {}), secret_values=secret_values)
    if not isinstance(sanitized, dict):
        sanitized = {"value": sanitized}
    encoded = json.dumps(sanitized, sort_keys=True)
    if len(encoded.encode("utf-8")) <= MAX_PAYLOAD_BYTES:
        return sanitized
    return {
        "truncated": True,
        "original_bytes": len(encoded.encode("utf-8")),
        "keys": sorted(sanitized)[:MAX_PAYLOAD_ITEMS],
    }


def sanitize_error_message(message: Any, *, secret_values: Iterable[str] = ()) -> str:
    """Bounded, control-character free, secret-redacted error text for audit records."""

    text = sanitize_feedback_message(message, max_chars=MAX_ERROR_MESSAGE_CHARS * 2)
    text = redact_secrets(text, secret_values=secret_values)
    return text[:MAX_ERROR_MESSAGE_CHARS]


# ---------------------------------------------------------------------------
# Database recording
# ---------------------------------------------------------------------------

INSERT_JOB_AUDIT_EVENT_SQL = """
    INSERT INTO workflows.job_audit_events
        (scan_id, assessment_id, job_kind, job_id, attempt, event, payload)
    VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
"""


def _optional_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def record_job_audit_event(
    conn,
    *,
    scan_id: int | None,
    assessment_id: int | None,
    job_kind: str,
    job_id: int | None,
    attempt: int | None,
    event: str,
    payload: dict,
) -> None:
    """Insert one audit event on ``conn``; never raises into the job path.

    The insert runs inside ``conn.transaction()`` when available (a savepoint
    if the caller already has a transaction open), so a failed insert cannot
    poison the caller's transaction. The caller remains responsible for
    committing ``conn``.
    """

    try:
        kind = _identifier(job_kind, "")
        event_name = _identifier(event, "")
        if not kind or not event_name:
            raise ValueError(f"invalid job audit identifiers: job_kind={job_kind!r} event={event!r}")
        sanitized = sanitize_audit_payload(payload)
        params = (
            _optional_int(scan_id),
            _optional_int(assessment_id),
            kind,
            _optional_int(job_id),
            _optional_int(attempt),
            event_name,
            json.dumps(sanitized, sort_keys=True),
        )
        transaction = getattr(conn, "transaction", None)
        if callable(transaction):
            with transaction():
                conn.execute(INSERT_JOB_AUDIT_EVENT_SQL, params)
        else:
            conn.execute(INSERT_JOB_AUDIT_EVENT_SQL, params)
    except Exception as exc:  # noqa: BLE001 - audit recording must never fail a job
        LOGGER.warning(
            "could not record job audit event %s for %s job %s: %s",
            event,
            job_kind,
            job_id,
            type(exc).__name__,
        )


# ---------------------------------------------------------------------------
# Harness output summaries
# ---------------------------------------------------------------------------


def _bounded_tool_name(name: Any) -> str:
    text = sanitize_feedback_message(name, max_chars=MAX_TOOL_NAME_CHARS) if name is not None else ""
    return text or "unknown"


def _is_web_tool(name: str) -> bool:
    return name.replace("-", "_").lower() in WEB_TOOL_NAMES


def _redact_url_path(path: str) -> str:
    segments = []
    for segment in path.split("/"):
        if len(segment) >= _URL_SECRET_SEGMENT_MIN_CHARS and looks_high_entropy(segment):
            segments.append("[redacted]")
        else:
            segments.append(segment)
    return "/".join(segments)


def normalize_url(url: str) -> str | None:
    """Return ``host/path`` for an http(s) URL: no credentials, port, query or fragment."""

    try:
        parts = urlsplit(url.strip().rstrip(".,;:"))
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https"}:
        return None
    host = (parts.hostname or "").lower()
    if not host:
        return None
    path = _redact_url_path(parts.path or "/")
    path = redact_secrets(path)
    if len(path) > MAX_URL_PATH_CHARS:
        path = path[: MAX_URL_PATH_CHARS - 3] + "..."
    return f"{host}{path}"


def _strings_in(value: Any, *, depth: int = 0) -> Iterable[str]:
    if depth > 8:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _strings_in(item, depth=depth + 1)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _strings_in(item, depth=depth + 1)


class _SummaryBuilder:
    def __init__(self, output_format: str):
        self.format = output_format
        self.tool_counts: dict[str, int] = {}
        self.seen_tool_ids: set[str] = set()
        self.urls: list[str] = []
        self.url_set: set[str] = set()
        self.urls_truncated = False
        self.network_commands = 0
        self.turns: int | None = None
        self.turn_events = 0
        self.permission_denials: dict[str, int] = {}
        self.refusal_signal: str | None = None
        self.events = 0
        self.final_text: str | None = None

    def tool(self, name: Any, tool_input: Any = None, *, tool_id: Any = None) -> None:
        if tool_id is not None:
            key = str(tool_id)
            if key in self.seen_tool_ids:
                return
            self.seen_tool_ids.add(key)
        tool_name = _bounded_tool_name(name)
        if tool_name not in self.tool_counts and len(self.tool_counts) >= MAX_TOOL_NAMES:
            tool_name = "other"
        self.tool_counts[tool_name] = self.tool_counts.get(tool_name, 0) + 1
        self.inputs(tool_input)

    def inputs(self, tool_input: Any) -> None:
        if tool_input is None:
            return
        if isinstance(tool_input, str):
            try:
                decoded = json.loads(tool_input)
            except (TypeError, ValueError):
                decoded = None
            if isinstance(decoded, Mapping | list):
                tool_input = decoded
        if isinstance(tool_input, Mapping):
            command = next((tool_input[key] for key in _COMMAND_INPUT_KEYS if key in tool_input), None)
            command_text = " ".join(_strings_in(command)) if command is not None else ""
            if command_text and _NETWORK_COMMAND_RE.search(command_text):
                self.network_commands += 1
        for text in _strings_in(tool_input):
            for match in _URL_RE.finditer(text):
                normalized = normalize_url(match.group(0))
                if not normalized or normalized in self.url_set:
                    continue
                if len(self.urls) >= MAX_URLS:
                    self.urls_truncated = True
                    continue
                self.url_set.add(normalized)
                self.urls.append(normalized)

    def refusal(self, signal: str) -> None:
        if self.refusal_signal is None:
            self.refusal_signal = signal

    def result(self, parse_status: str) -> dict[str, Any]:
        web_tool_calls = {name: count for name, count in self.tool_counts.items() if _is_web_tool(name)}
        if self.refusal_signal is None and self.final_text and "{" not in self.final_text:
            if _REFUSAL_TEXT_RE.search(self.final_text[:2000]):
                self.refusal("text_pattern")
        summary: dict[str, Any] = {
            "parse_status": parse_status,
            "format": self.format,
            "turns": self.turns if self.turns is not None else (self.turn_events or None),
            "tool_use_counts": dict(sorted(self.tool_counts.items())),
            "tool_use_total": sum(self.tool_counts.values()),
            "web_tool_calls": dict(sorted(web_tool_calls.items())),
            "web_tool_call_total": sum(web_tool_calls.values()),
            "network_command_count": self.network_commands,
            "urls": self.urls,
            "urls_truncated": self.urls_truncated,
            "refusal_detected": self.refusal_signal is not None,
        }
        if self.refusal_signal is not None:
            summary["refusal_signal"] = self.refusal_signal
        if self.permission_denials:
            summary["permission_denials"] = dict(sorted(self.permission_denials.items()))
        return summary


def _json_lines(text: str) -> Iterable[dict[str, Any]]:
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate.startswith("{"):
            continue
        try:
            event = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(event, dict):
            yield event


def _claude_content_blocks(builder: _SummaryBuilder, message: Mapping[str, Any]) -> None:
    content = message.get("content")
    if not isinstance(content, list):
        return
    texts = []
    for block in content:
        if not isinstance(block, Mapping):
            continue
        block_type = block.get("type")
        if block_type in {"tool_use", "server_tool_use", "mcp_tool_use"}:
            builder.tool(block.get("name"), block.get("input"), tool_id=block.get("id"))
        elif block_type == "text" and isinstance(block.get("text"), str):
            texts.append(block["text"])
        elif block_type == "refusal":
            builder.refusal("content_block")
    if texts:
        builder.final_text = "".join(texts)
    if message.get("stop_reason") == "refusal":
        builder.refusal("stop_reason")


def _claude_result_event(builder: _SummaryBuilder, event: Mapping[str, Any]) -> None:
    num_turns = event.get("num_turns")
    if isinstance(num_turns, int) and not isinstance(num_turns, bool):
        builder.turns = num_turns
    if event.get("stop_reason") == "refusal":
        builder.refusal("stop_reason")
    if isinstance(event.get("result"), str):
        builder.final_text = event["result"]
    denials = event.get("permission_denials")
    if isinstance(denials, list):
        for denial in denials[:MAX_PAYLOAD_ITEMS]:
            if not isinstance(denial, Mapping):
                continue
            name = _bounded_tool_name(denial.get("tool_name"))
            builder.permission_denials[name] = builder.permission_denials.get(name, 0) + 1
            builder.inputs(denial.get("tool_input"))


def _summarize_claude(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if not stripped:
        return None
    # --output-format json: one result object with totals only.
    if stripped.startswith("{") and "\n{" not in stripped:
        try:
            wrapper = json.loads(stripped)
        except ValueError:
            wrapper = None
        if isinstance(wrapper, dict) and wrapper.get("type") == "result":
            builder = _SummaryBuilder("claude_json")
            _claude_result_event(builder, wrapper)
            return builder.result("summary_only")
    builder = _SummaryBuilder("claude_stream_json")
    recognized = False
    assistant_messages: set[str] = set()
    event_types: set[str] = set()
    for event in _json_lines(text):
        event_type = event.get("type")
        if event_type not in {"system", "assistant", "user", "result", "stream_event", "error"}:
            continue
        recognized = True
        builder.events += 1
        event_types.add(event_type)
        if event_type == "assistant" and isinstance(event.get("message"), Mapping):
            message = event["message"]
            if message.get("id") is not None:
                assistant_messages.add(str(message["id"]))
            _claude_content_blocks(builder, message)
        elif event_type == "result":
            _claude_result_event(builder, event)
    if not recognized:
        return None
    if builder.turns is None and assistant_messages:
        builder.turns = len(assistant_messages)
    if event_types <= {"result", "error"}:
        # Only a final result object (json output with surrounding noise): totals only.
        builder.format = "claude_json"
        return builder.result("summary_only")
    return builder.result("ok")


_CODEX_NON_TOOL_ITEMS = frozenset({"agent_message", "reasoning", "user_message", "error", "todo_list"})


def _codex_item(builder: _SummaryBuilder, item: Mapping[str, Any]) -> None:
    item_type = str(item.get("type") or "")
    if item_type == "agent_message" and isinstance(item.get("text"), str):
        builder.final_text = item["text"]
        return
    if not item_type or item_type in _CODEX_NON_TOOL_ITEMS:
        return
    if item_type == "mcp_tool_call":
        name = f"mcp:{item.get('server') or 'unknown'}/{item.get('tool') or 'unknown'}"
        tool_input = item.get("arguments")
    elif item_type == "command_execution":
        name = item_type
        tool_input = {"command": item.get("command")}
    elif item_type == "web_search":
        name = item_type
        tool_input = None
    elif item_type == "file_change":
        name = item_type
        tool_input = None
    else:
        name = item_type
        tool_input = None
    builder.tool(name, tool_input, tool_id=item.get("id"))


def _codex_response_item(builder: _SummaryBuilder, payload: Mapping[str, Any]) -> None:
    payload_type = str(payload.get("type") or "")
    if payload_type in {"function_call", "custom_tool_call"}:
        builder.tool(
            payload.get("name"),
            payload.get("arguments") if payload_type == "function_call" else payload.get("input"),
            tool_id=payload.get("call_id"),
        )
    elif payload_type == "local_shell_call":
        action = payload.get("action") if isinstance(payload.get("action"), Mapping) else {}
        builder.tool("local_shell", action, tool_id=payload.get("call_id"))
    elif payload_type == "web_search_call":
        builder.tool("web_search", None, tool_id=payload.get("id"))
    elif payload_type == "message":
        content = payload.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, Mapping) and block.get("type") == "refusal":
                    builder.refusal("content_block")


def _summarize_codex(text: str) -> dict[str, Any] | None:
    builder = _SummaryBuilder("codex_jsonl")
    recognized = False
    for event in _json_lines(text):
        event_type = str(event.get("type") or "")
        payload = event.get("payload") if isinstance(event.get("payload"), Mapping) else None
        if event_type in {"thread.started", "turn.started", "turn.completed", "turn.failed", "error"}:
            recognized = True
            if event_type == "turn.completed":
                builder.turn_events += 1
            continue
        if event_type.startswith("item.") and isinstance(event.get("item"), Mapping):
            recognized = True
            item = event["item"]
            # Items carry stable ids across started/updated/completed; count each once.
            if event_type == "item.completed" or (
                event_type in {"item.started", "item.updated"} and item.get("id") is not None
            ):
                _codex_item(builder, item)
            continue
        if event_type == "response_item" and payload is not None:
            recognized = True
            _codex_response_item(builder, payload)
            continue
        if event_type in {"session_meta", "event_msg", "turn_context"}:
            recognized = True
            if payload is not None and payload.get("type") == "task_complete":
                builder.turn_events += 1
                if isinstance(payload.get("last_agent_message"), str):
                    builder.final_text = payload["last_agent_message"]
    if not recognized:
        return None
    return builder.result("ok")


def summarize_harness_output(output: str | None, *, harness: str) -> dict:
    """Summarize what the agent did from raw harness stdout.

    Understands Claude Code ``stream-json``/``json`` and Codex ``--json``
    JSONL (including Codex session files). Returns tool-use counts by tool
    name, web tool calls, URLs referenced in tool inputs (host and path only),
    the number of turns and a ``parse_status`` of ``ok``, ``summary_only`` (a
    totals-only format) or ``unavailable`` (unknown or empty output).
    """

    if not isinstance(output, str) or not output.strip():
        return {"parse_status": "unavailable"}
    harness_name = str(harness or "").strip().lower()
    parsers: list[Callable[[str], dict[str, Any] | None]]
    if harness_name in {"codex", "codex-cli"}:
        parsers = [_summarize_codex, _summarize_claude]
    else:
        parsers = [_summarize_claude, _summarize_codex]
    for parser in parsers:
        try:
            summary = parser(output)
        except Exception:  # noqa: BLE001 - summaries are diagnostic only
            LOGGER.debug("harness output summary failed", exc_info=True)
            summary = None
        if summary is not None:
            return summary
    return {"parse_status": "unavailable"}


def _harness_output_text(output: Any) -> str | None:
    if output is None:
        return None
    if isinstance(output, str):
        return output
    stdout = getattr(output, "stdout", None)
    if isinstance(stdout, str) and stdout.strip():
        return stdout
    files = getattr(output, "files", None) or {}
    if isinstance(files, Mapping):
        for name, contents in files.items():
            if str(name).startswith("session-") and isinstance(contents, str) and contents.strip():
                return contents
    return stdout if isinstance(stdout, str) else None


def summarize_harness_result_output(output: Any, *, harness: str) -> dict[str, Any]:
    """Like :func:`summarize_harness_output` for a ``HarnessOutput``-like object."""

    summary = summarize_harness_output(_harness_output_text(output), harness=harness)
    if summary.get("parse_status") == "unavailable" and output is not None and not isinstance(output, str):
        files = getattr(output, "files", None) or {}
        if isinstance(files, Mapping):
            for name, contents in files.items():
                if str(name).startswith("session-") and isinstance(contents, str):
                    fallback = summarize_harness_output(contents, harness=harness)
                    if fallback.get("parse_status") != "unavailable":
                        return fallback
    return summary


def _number(value: Any) -> int | float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    return None


def summarize_usage(usage: Any) -> dict[str, Any] | None:
    """Token, cost and web-tool counters from a harness ``usage`` dict."""

    if not isinstance(usage, Mapping):
        return None
    nested = usage.get("usage") if isinstance(usage.get("usage"), Mapping) else {}
    summary: dict[str, Any] = {}
    for key in _USAGE_NUMBER_KEYS:
        value = _number(usage.get(key))
        if value is None:
            value = _number(nested.get(key))
        if value is not None:
            summary[key] = value
    cost = _number(usage.get("total_cost_usd"))
    if cost is not None:
        summary["total_cost_usd"] = cost
    server_tool_use = None
    for source in (usage, nested):
        candidate = source.get("server_tool_use")
        if isinstance(candidate, Mapping):
            server_tool_use = candidate
            break
    if server_tool_use is not None:
        for key in ("web_search_requests", "web_fetch_requests"):
            value = _number(server_tool_use.get(key))
            if value is not None:
                summary[key] = value
    model_usage = usage.get("modelUsage")
    if isinstance(model_usage, Mapping):
        for key in ("web_search_requests", "web_fetch_requests"):
            total = 0
            seen = False
            for entry in model_usage.values():
                if isinstance(entry, Mapping):
                    value = _number(entry.get(key) if key in entry else entry.get(_camel(key)))
                    if value is not None:
                        total += value
                        seen = True
            if seen and key not in summary:
                summary[key] = total
    subagents = usage.get("subagents") if isinstance(usage.get("subagents"), Mapping) else None
    if subagents is not None:
        count = _number(subagents.get("count"))
        if count is not None:
            summary["subagent_count"] = count
    return summary


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(part.title() for part in rest)


# ---------------------------------------------------------------------------
# Isolation profile (optional module)
# ---------------------------------------------------------------------------


def isolation_profile_summary() -> Any:
    """Return the scan isolation profile when the optional module provides one."""

    try:
        from . import scan_isolation  # type: ignore[attr-defined]
    except ImportError:
        return None
    profile_function = getattr(scan_isolation, "scan_isolation_profile", None)
    if not callable(profile_function):
        return None
    try:
        profile = profile_function()
    except Exception as exc:  # noqa: BLE001 - diagnostics must not fail the job
        return {"error": type(exc).__name__}
    if is_dataclass(profile) and not isinstance(profile, type):
        profile = asdict(profile)
    if isinstance(profile, Mapping | list | str | int | float | bool) or profile is None:
        return profile
    return str(profile)


# ---------------------------------------------------------------------------
# Per-job recorder
# ---------------------------------------------------------------------------


def error_code(error: BaseException | None) -> str | None:
    if error is None:
        return None
    code = getattr(error, "code", None)
    if isinstance(code, str) and code and hasattr(error, "public_message"):
        return code
    if isinstance(error, OutputValidationError):
        return "output_validation_error"
    if isinstance(error, json.JSONDecodeError):
        return "invalid_json"
    return _identifier(type(error).__name__.replace("Error", "_error"), "error")


def _public_error_message(error: BaseException) -> str:
    public_message = getattr(error, "public_message", None)
    if isinstance(public_message, str) and hasattr(error, "code"):
        return public_message
    if isinstance(error, json.JSONDecodeError):
        return f"{error.msg} (line {error.lineno}, column {error.colno})"
    return str(error)


class JobAuditTrail:
    """Best-effort audit recorder bound to one engine job.

    ``connect`` is a context-manager factory such as ``Database.connect``.
    Each event uses its own short connection and commit, so recording never
    joins (or rolls back) the job's own transactions. All public methods
    swallow their own errors.
    """

    def __init__(
        self,
        connect: Callable[[], Any] | None,
        *,
        scan_id: int | None,
        job_kind: str,
        job_id: int | None = None,
        assessment_id: int | None = None,
        data_dir: str | None = None,
        **context: Any,
    ):
        self.connect = connect
        self.scan_id = _optional_int(scan_id)
        self.assessment_id = _optional_int(assessment_id)
        self.job_kind = _identifier(job_kind, "job")
        self.job_id = _optional_int(job_id)
        self.data_dir = data_dir
        self.context: dict[str, Any] = {key: value for key, value in context.items() if value is not None}
        self.env: Mapping[str, Any] | None = None
        self.succeeded = False
        self.finished = False
        self.attempts = 0
        self._attempt_started_at: dict[int, float] = {}
        self._secret_values: tuple[str, ...] = tuple(secret_values_from_env(None))

    # -- configuration -----------------------------------------------------

    def bind(self, *, job_id: int | None = None, env: Mapping[str, Any] | None = None, **context: Any) -> None:
        """Attach the claimed job id, the job environment (for redaction) or context."""

        try:
            if job_id is not None:
                self.job_id = _optional_int(job_id)
            if env is not None:
                self.env = env
                self._secret_values = tuple(secret_values_from_env(env))
            self.context.update({key: value for key, value in context.items() if value is not None})
        except Exception:  # noqa: BLE001
            LOGGER.debug("job audit bind failed", exc_info=True)

    # -- recording ---------------------------------------------------------

    def record(self, event: str, payload: Mapping[str, Any], *, attempt: int | None = None) -> None:
        if self.connect is None or self.job_id is None:
            return
        try:
            sanitized = sanitize_audit_payload(payload, secret_values=self._secret_values)
            with self.connect() as conn:
                record_job_audit_event(
                    conn,
                    scan_id=self.scan_id,
                    assessment_id=self.assessment_id,
                    job_kind=self.job_kind,
                    job_id=self.job_id,
                    attempt=attempt,
                    event=event,
                    payload=sanitized,
                )
                commit = getattr(conn, "commit", None)
                if callable(commit):
                    commit()
        except Exception as exc:  # noqa: BLE001 - audit recording must never fail a job
            LOGGER.warning(
                "could not record job audit event %s for %s job %s: %s",
                event,
                self.job_kind,
                self.job_id,
                type(exc).__name__,
            )

    def start_attempt(
        self,
        attempt: int,
        *,
        prompt: str,
        feedback_errors: list[str] | None = None,
        runner_image: str | None = None,
        **extra: Any,
    ) -> str:
        """Record the start of ``attempt`` and return the prompt to send.

        When ``feedback_errors`` is non-empty the prompt carries the bounded
        validation feedback and a ``retry_feedback_applied`` event is recorded.
        If building the feedback fails, the original prompt is returned.
        """

        attempt_prompt = prompt
        try:
            self.attempts = max(self.attempts, int(attempt))
            self._attempt_started_at[int(attempt)] = time.monotonic()
            if feedback_errors:
                attempt_prompt = prompt_with_validation_feedback(prompt, feedback_errors, attempt=attempt)
                if attempt_prompt != prompt:
                    self.record(
                        EVENT_RETRY_FEEDBACK_APPLIED,
                        {
                            "errors": [
                                sanitize_error_message(error, secret_values=self._secret_values)
                                for error in feedback_errors[:MAX_VALIDATION_ERRORS]
                            ],
                            "feedback_chars": len(attempt_prompt) - len(prompt),
                        },
                        attempt=attempt,
                    )
            payload = {
                **self.context,
                "prompt_sha256": prompt_sha256(attempt_prompt),
                "prompt_chars": len(attempt_prompt),
                "base_prompt_sha256": prompt_sha256(prompt),
                "feedback_applied": attempt_prompt != prompt,
                "runner_image": runner_image or _default_runner_image(),
                "runner_image_source": "snapshot" if runner_image else "default",
                "isolation_profile": isolation_profile_summary(),
                **extra,
            }
            self.record(EVENT_ATTEMPT_STARTED, payload, attempt=attempt)
        except Exception:  # noqa: BLE001
            LOGGER.debug("job audit start_attempt failed", exc_info=True)
        return attempt_prompt

    def _duration_ms(self, attempt: int) -> int | None:
        started = self._attempt_started_at.get(int(attempt))
        if started is None:
            return None
        return int((time.monotonic() - started) * 1000)

    def _attempt_output_payload(self, attempt: int, output: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tool_use": summarize_harness_result_output(output, harness=str(self.context.get("harness") or "")),
        }
        if output is not None and transcripts_enabled(self.data_dir):
            path = persist_job_transcript(
                self.data_dir,
                output,
                scan_id=self.scan_id,
                assessment_id=self.assessment_id,
                job_kind=self.job_kind,
                job_id=self.job_id,
                attempt=attempt,
                header={"harness": self.context.get("harness"), "model": self.context.get("model")},
                env=self.env,
            )
            if path:
                payload["transcript_path"] = path
        return payload

    def attempt_succeeded(self, attempt: int, *, result: Any = None, **extra: Any) -> None:
        try:
            self.succeeded = True
            output = getattr(result, "output", None)
            payload = {
                "outcome": "succeeded",
                "duration_ms": self._duration_ms(attempt),
                "usage": summarize_usage(getattr(result, "usage", None)),
                **self._attempt_output_payload(attempt, output),
                **extra,
            }
            self.record(EVENT_ATTEMPT_FINISHED, payload, attempt=attempt)
        except Exception:  # noqa: BLE001
            LOGGER.debug("job audit attempt_succeeded failed", exc_info=True)

    def attempt_failed(
        self, attempt: int, error: BaseException, *, result: Any = None, **extra: Any
    ) -> list[str] | None:
        """Record a failed attempt; return validation feedback for the next attempt.

        Returns ``None`` when the failure is not an output-format problem (for
        example a refusal, a cyber-safety block, a rate limit or any other
        harness failure), in which case the next attempt uses the original prompt.
        """

        feedback: list[str] | None = None
        output = getattr(error, "output", None) or getattr(result, "output", None)
        summary: dict[str, Any] = {}
        try:
            output_payload = self._attempt_output_payload(attempt, output)
            summary = output_payload.get("tool_use") or {}
        except Exception:  # noqa: BLE001
            output_payload = {}
            LOGGER.debug("job audit output summary failed", exc_info=True)
        try:
            feedback = validation_feedback_errors(error, refusal_detected=bool(summary.get("refusal_detected")))
        except Exception:  # noqa: BLE001
            feedback = None
        try:
            validation_errors = (
                [sanitize_error_message(error, secret_values=self._secret_values)]
                if isinstance(error, OutputValidationError | json.JSONDecodeError)
                else []
            )
            code = error_code(error)
            payload = {
                "outcome": _failure_outcome(code),
                "duration_ms": self._duration_ms(attempt),
                "error_code": code,
                "error_message": sanitize_error_message(
                    _public_error_message(error), secret_values=self._secret_values
                ),
                "retryable": getattr(error, "retryable", None),
                "exit_code": getattr(error, "exit_code", None),
                "validation_errors": validation_errors,
                "feedback_eligible": bool(feedback),
                "usage": summarize_usage(getattr(result, "usage", None) or _error_usage(error)),
                **output_payload,
                **extra,
            }
            self.record(EVENT_ATTEMPT_FINISHED, payload, attempt=attempt)
        except Exception:  # noqa: BLE001
            LOGGER.debug("job audit attempt_failed failed", exc_info=True)
        return feedback

    def finish(self, *, error: BaseException | None = None, status: str | None = None, **extra: Any) -> None:
        """Record ``job_finished`` once.

        Without an explicit ``status`` the outcome is ``completed`` when an
        attempt succeeded and no error is passed, ``interrupted`` for rate
        limits and for jobs set aside without a result, else ``failed``.
        """

        if self.finished or self.job_id is None:
            return
        self.finished = True
        try:
            if status is None:
                if error is not None:
                    status = "interrupted" if _is_rate_limit_error(error) else "failed"
                else:
                    status = "completed" if self.succeeded else "interrupted"
            payload: dict[str, Any] = {"status": status, "attempts": self.attempts}
            if error is not None:
                payload["error_type"] = type(error).__name__
                payload["error_message"] = sanitize_error_message(
                    _public_error_message(error), secret_values=self._secret_values
                )
            payload.update(extra)
            self.record(EVENT_JOB_FINISHED, payload)
        except Exception:  # noqa: BLE001
            LOGGER.debug("job audit finish failed", exc_info=True)


def _error_usage(error: BaseException | None) -> Any:
    """Usage a harness attached to ``error`` (or to an error it wraps), if any."""

    seen: set[int] = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        usage = getattr(error, "usage", None)
        if isinstance(usage, Mapping):
            return usage
        error = error.__cause__ or error.__context__
    return None


def _failure_outcome(code: str | None) -> str:
    if code in {"rate_limited", "account_quota_limited", "provider_throttled", "subagent_limited"}:
        return "rate_limited"
    if code == "access_program_unknown":
        # Held before anything was sent: the access-program catalog could not be read.
        return "deferred"
    if code == "cyber_safety_blocked":
        return "blocked"
    if code in {"output_validation_error", "invalid_json", "invalid_output"}:
        return "rejected"
    return "failed"


def _is_rate_limit_error(error: BaseException) -> bool:
    # RateLimitExhausted (steps), PostProcessRateLimited and ClaudeCredentialRateLimited
    # all carry a retry delay and a limit kind; duck typing keeps this module import-light.
    return hasattr(error, "retry_after_seconds") and hasattr(error, "limit_kind")


def _default_runner_image() -> str | None:
    value = os.getenv("ENGINE_SCAN_RUNNER_IMAGE", "open-kritt-engine:local").strip()
    return value or None
