"""Bounded validation feedback for retried structured-output jobs.

When a model's final answer cannot be parsed as JSON or fails schema
validation, the engine retries the job. Re-sending the identical prompt lets a
model repeat the same formatting mistake, so the retry appends a short section
listing the validator's messages.

The section is deliberately conservative:

* it contains validator messages only, never the model's raw output;
* quoted fragments inside a message (which may echo model output) are
  truncated, and control characters are stripped;
* messages are de-duplicated and bounded both in count and in total size.

Each attempt runs in a fresh model session, so the wording describes "a
previous attempt" rather than assuming the model remembers its own answer.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterable
from typing import Any

from .schema import OutputValidationError

DEFAULT_MAX_ITEMS = 10
DEFAULT_MAX_CHARS = 2000
MAX_ITEM_CHARS = 300
MAX_QUOTED_FRAGMENT_CHARS = 40
MAX_BRACKETED_FRAGMENT_CHARS = 80
ELLIPSIS = "..."

FEEDBACK_HEADING = "## Previous attempt rejected"
FEEDBACK_INTRO = (
    "A previous attempt at this task was rejected because its final output did not satisfy "
    "the required output format. The validator reported:"
)
FEEDBACK_INSTRUCTIONS = (
    "Avoid these mistakes. When you finish, return only one corrected JSON object that satisfies "
    "the JSON Schema already given above, with every required field present and no extra fields. "
    "Do not wrap it in markdown fences and do not add any text before or after the JSON object."
)
INVALID_OUTPUT_FEEDBACK = "The final response did not contain a parseable JSON object that matches the required schema."

# HarnessError codes that mean "the model answered, but not with usable JSON".
# Anything else (refusals, cyber-safety blocks, rate limits, timeouts, process
# or provider failures) is not an output-format problem and gets no feedback.
FEEDBACK_HARNESS_ERROR_CODES = frozenset({"invalid_output"})

_QUOTED_FRAGMENT_RE = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", re.DOTALL)
_WHITESPACE_RE = re.compile(r"\s+")


def _strip_control_characters(text: str) -> str:
    cleaned = []
    for character in text:
        if character in "\t\n\r":
            cleaned.append(" ")
            continue
        if unicodedata.category(character).startswith("C"):
            continue
        cleaned.append(character)
    return "".join(cleaned)


def _truncate(text: str, limit: int) -> str:
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    if limit <= len(ELLIPSIS):
        return text[:limit]
    return text[: limit - len(ELLIPSIS)] + ELLIPSIS


def _truncate_quoted_fragment(match: re.Match[str]) -> str:
    fragment = match.group(0)
    quote = fragment[0]
    body = fragment[1:-1]
    if len(body) <= MAX_QUOTED_FRAGMENT_CHARS:
        return fragment
    return f"{quote}{body[:MAX_QUOTED_FRAGMENT_CHARS]}{ELLIPSIS}{quote}"


def _truncate_bracketed_fragments(text: str) -> str:
    """Collapse long ``{...}``/``[...]`` reprs that validators embed in messages."""

    output: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        character = text[index]
        if character not in "{[":
            output.append(character)
            index += 1
            continue
        closing = "}" if character == "{" else "]"
        depth = 0
        end = None
        for position in range(index, length):
            current = text[position]
            if current == character:
                depth += 1
            elif current == closing:
                depth -= 1
                if depth == 0:
                    end = position
                    break
        if end is None:
            output.append(text[index:])
            break
        fragment = text[index : end + 1]
        if len(fragment) > MAX_BRACKETED_FRAGMENT_CHARS:
            fragment = f"{fragment[: MAX_BRACKETED_FRAGMENT_CHARS - len(ELLIPSIS) - 1]}{ELLIPSIS}{closing}"
        output.append(fragment)
        index = end + 1
    return "".join(output)


def sanitize_feedback_message(message: Any, *, max_chars: int = MAX_ITEM_CHARS) -> str:
    """Return one validator message that is safe and short enough to echo back."""

    text = message if isinstance(message, str) else str(message or "")
    text = _strip_control_characters(text)
    text = _QUOTED_FRAGMENT_RE.sub(_truncate_quoted_fragment, text)
    text = _truncate_bracketed_fragments(text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    return _truncate(text, max_chars)


def _unique_messages(errors: Iterable[Any]) -> list[str]:
    seen: set[str] = set()
    messages: list[str] = []
    for error in errors:
        message = sanitize_feedback_message(error)
        if not message:
            continue
        key = message.casefold()
        if key in seen:
            continue
        seen.add(key)
        messages.append(message)
    return messages


def validation_feedback_section(
    errors: list[str],
    *,
    max_items: int = DEFAULT_MAX_ITEMS,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> str:
    """Build the bounded "previous attempt was rejected" prompt section.

    Returns an empty string when there is nothing to report. The returned text
    never exceeds ``max_chars`` characters and lists at most ``max_items``
    de-duplicated, sanitized messages.
    """

    if isinstance(errors, str):
        errors = [errors]
    messages = _unique_messages(errors or [])
    if not messages or max_chars <= 0:
        return ""
    max_items = max(1, int(max_items))
    total = len(messages)

    def render(lines: list[str]) -> str:
        omitted = total - len(lines)
        if omitted:
            lines = lines + [f"- ({omitted} more validation error{'s' if omitted != 1 else ''} omitted)"]
        return f"{FEEDBACK_HEADING}\n{FEEDBACK_INTRO}\n" + "\n".join(lines) + f"\n{FEEDBACK_INSTRUCTIONS}"

    selected: list[str] = []
    for message in messages[:max_items]:
        candidate = selected + [f"- {message}"]
        if len(render(candidate)) <= max_chars:
            selected = candidate
            continue
        if not selected:
            # Always try to keep the first (most relevant) message, shortened.
            budget = max_chars - len(render(["- "]))
            if budget > len(ELLIPSIS):
                selected = [f"- {_truncate(message, budget)}"]
        break
    return _truncate(render(selected), max_chars)


def prompt_with_validation_feedback(prompt: str, errors: list[str], *, attempt: int) -> str:
    """Append validation feedback for ``attempt`` (the attempt about to run).

    The original prompt, including the schema instructions it already carries,
    is kept unchanged; the feedback section is appended after it.
    """

    section = validation_feedback_section(errors)
    if not section:
        return prompt
    attempt_number = max(1, int(attempt))
    return f"{prompt}\n\n---\n{section}\nThis is attempt {attempt_number}."


# Generic repair hints for the most common JSON syntax errors, keyed by the
# ``json`` module's message prefix. They describe JSON syntax only.
JSON_ERROR_HINTS = (
    (
        "Expecting ',' delimiter",
        "Separate adjacent array items and object members with commas, and close every bracket "
        "with the matching bracket type.",
    ),
    (
        "Expecting property name enclosed in double quotes",
        "Remove trailing commas and put every property name in double quotes.",
    ),
    ("Illegal trailing comma", "Remove the trailing comma before the closing bracket."),
    ("Unterminated string", "Close every string and escape quotes and line breaks inside strings."),
    ("Invalid control character", "Escape line breaks and tabs inside strings as \\n and \\t."),
    ("Invalid \\escape", "Escape backslashes inside strings as \\\\."),
    ("Extra data", "Return exactly one JSON object and nothing after it."),
)


def _json_error_message(error: json.JSONDecodeError) -> str:
    message = (
        f"The final response was not valid JSON: {error.msg} "
        f"(line {error.lineno}, column {error.colno} of the JSON text)."
    )
    for prefix, hint in JSON_ERROR_HINTS:
        if error.msg.startswith(prefix):
            return f"{message} {hint}"
    return message


def _cause_chain(error: BaseException) -> Iterable[BaseException]:
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def validation_feedback_errors(error: BaseException, *, refusal_detected: bool = False) -> list[str] | None:
    """Return the messages to feed back for ``error``, or ``None`` if none apply.

    Only output-format failures qualify: schema/semantic validation errors,
    JSON decoding errors, and harness errors that mean the model answered
    without a usable JSON object. Provider refusals, cyber-safety blocks,
    rate limits and other harness failures return ``None`` so the next attempt
    uses the original prompt.
    """

    if refusal_detected:
        return None
    if isinstance(error, OutputValidationError):
        message = sanitize_feedback_message(error)
        return [message] if message else [INVALID_OUTPUT_FEEDBACK]
    if isinstance(error, json.JSONDecodeError):
        return [_json_error_message(error)]
    code = getattr(error, "code", None)
    if isinstance(code, str) and hasattr(error, "public_message"):
        if code not in FEEDBACK_HARNESS_ERROR_CODES:
            return None
        messages = [INVALID_OUTPUT_FEEDBACK]
        for cause in _cause_chain(error):
            if isinstance(cause, json.JSONDecodeError):
                messages.append(_json_error_message(cause))
                break
        return messages
    return None
