"""Deterministic verification of model-cited evidence against a pristine workspace copy.

Two evidence kinds are accepted:

* ``location``: ``{kind, path, line_start, line_end, snippet}``. The path is
  normalized and must resolve (symlinks included) to a regular, non-binary file
  inside the evidence root. It is verified only when the whitespace-normalized
  snippet occurs within lines ``[line_start - 3, line_end + 3]``.
* ``search``: ``{kind, pattern, path_glob, expectation}``. The engine re-runs the
  search itself over workspace files (skipping ``.git``, vendored dependency and
  build directories, symlinks, binaries and files over 2 MiB) under a byte budget
  and a hard timeout in a separate process. ``match`` is verified by at least one
  matching file; ``no_match`` only by a complete search that scanned at least
  one file and matched none.

The evidence root is an engine-side copy of the target that no runner can write
to. When it is unavailable every item is ``unverifiable``, which callers treat
as unverified (fail closed).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .paths import RUNNER_WORKDIR, display_relative_path, path_has_parent_reference

try:  # Python 3.11+
    import re._parser as _sre_parse  # type: ignore[import-not-found]
    from re import _constants as _sre_constants  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Python 3.10
    import sre_constants as _sre_constants  # type: ignore[no-redef]
    import sre_parse as _sre_parse  # type: ignore[no-redef]

EVIDENCE_KINDS = ("location", "search")
SEARCH_EXPECTATIONS = ("match", "no_match")
SNIPPET_WINDOW_LINES = 3
MIN_SNIPPET_CHARS = 8
MAX_SNIPPET_CHARS = 2000
MAX_LOCATION_SPAN_LINES = 400
MAX_PATTERN_CHARS = 256
MAX_GLOB_CHARS = 200
MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_SEARCH_BUDGET_BYTES = 64 * 1024 * 1024
DEFAULT_SEARCH_TIMEOUT_SECONDS = 60.0
MAX_EVIDENCE_ITEMS = 25
MAX_LISTED_FILES = 200_000
SKIPPED_DIRECTORIES = frozenset(
    {
        ".git",
        "node_modules",
        "vendor",
        "dist",
        "build",
        ".venv",
        "venv",
        "target",
        "bower_components",
        "__pycache__",
        ".tox",
        ".vs",
        "TestResults",
    }
)
# .NET build output (bin/, obj/) is skipped only next to a .NET project file, because
# bin/ is also a common source directory (for example Node and Ruby executables).
DOTNET_BUILD_OUTPUT_DIRECTORIES = frozenset({"bin", "obj"})
DOTNET_PROJECT_EXTENSIONS = (".csproj", ".fsproj", ".vbproj")
GENERATED_ROOT_FILES = frozenset({"WORKSPACE.json", "WORKSPACE.md"})
_ELLIPSIS_RE = re.compile(r"\.\.\.|…")
_SEARCH_WORKER = Path(__file__).resolve().parent / "search_worker.py"


# ---------------------------------------------------------------------------
# Evidence root
# ---------------------------------------------------------------------------


class EvidenceRoot:
    """A read-only view of the pristine workspace copy used for verification."""

    def __init__(self, root: str | os.PathLike[str] | None, *, unavailable_reason: str | None = None):
        self.unavailable_reason = unavailable_reason
        self.root: str | None = None
        if root is not None and unavailable_reason is None:
            real = os.path.realpath(os.fspath(root))
            if os.path.isdir(real):
                self.root = real
            else:
                self.unavailable_reason = "evidence workspace is not readable by the engine"
        elif root is None and unavailable_reason is None:
            self.unavailable_reason = "evidence workspace is not available"
        self._files: list[str] | None = None
        self._files_lock = threading.Lock()

    @property
    def available(self) -> bool:
        return self.root is not None

    def files(self) -> list[str]:
        """Repository-relative regular files eligible for search and coverage (cached)."""

        if self.root is None:
            return []
        with self._files_lock:
            if self._files is None:
                self._files = list_workspace_files(self.root)
            return list(self._files)


def list_workspace_files(root: str, *, limit: int = MAX_LISTED_FILES) -> list[str]:
    out: list[str] = []
    root = os.path.realpath(root)
    for current, directories, files in os.walk(root, followlinks=False):
        dotnet_project = any(name.lower().endswith(DOTNET_PROJECT_EXTENSIONS) for name in files)
        directories[:] = sorted(
            name
            for name in directories
            if name not in SKIPPED_DIRECTORIES
            and not (dotnet_project and name in DOTNET_BUILD_OUTPUT_DIRECTORIES)
            and not os.path.islink(os.path.join(current, name))
        )
        relative_dir = os.path.relpath(current, root)
        for name in sorted(files):
            full = os.path.join(current, name)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            relative = name if relative_dir == "." else f"{relative_dir}/{name}".replace(os.sep, "/")
            if relative_dir == "." and name in GENERATED_ROOT_FILES:
                continue
            out.append(relative)
            if len(out) >= limit:
                return out
    return out


# ---------------------------------------------------------------------------
# Normalization and shape validation
# ---------------------------------------------------------------------------


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def normalize_evidence_item(item: Any) -> dict[str, Any]:
    """Reduce a model evidence item to the fields of its kind (unknown kinds kept for rejection)."""

    if not isinstance(item, dict):
        return {"kind": "invalid", "description": ""}
    kind = str(item.get("kind") or "").strip()
    description = str(item.get("description") or "")[:1000]
    if kind == "location":
        return {
            "kind": "location",
            "path": str(item.get("path") or "")[:1000],
            "line_start": _int(item.get("line_start")) or 0,
            "line_end": _int(item.get("line_end")) or _int(item.get("line_start")) or 0,
            "snippet": str(item.get("snippet") or "")[: MAX_SNIPPET_CHARS * 2],
            "description": description,
        }
    if kind == "search":
        return {
            "kind": "search",
            "pattern": str(item.get("pattern") or "")[: MAX_PATTERN_CHARS * 2],
            "path_glob": str(item.get("path_glob") or "")[: MAX_GLOB_CHARS * 2],
            "expectation": str(item.get("expectation") or "").strip(),
            "description": description,
        }
    return {"kind": kind or "invalid", "description": description}


def whitespace_normalize(text: str) -> str:
    return " ".join(str(text or "").split())


_REPEAT_OPS = tuple(
    op
    for op in (
        _sre_constants.MAX_REPEAT,
        _sre_constants.MIN_REPEAT,
        getattr(_sre_constants, "POSSESSIVE_REPEAT", None),
    )
    if op is not None
)
_LARGE_REPEAT = 16


def _children(op, av) -> list:
    """Nested sub-patterns of one parsed regular-expression node."""

    if op in _REPEAT_OPS:
        return [av[2]]
    if op == _sre_constants.SUBPATTERN:
        return [av[-1]]
    if op == _sre_constants.BRANCH:
        return list(av[1])
    if op in (_sre_constants.ASSERT, _sre_constants.ASSERT_NOT):
        return [av[1]]
    if op == getattr(_sre_constants, "ATOMIC_GROUP", object()):
        return [av]
    if op == getattr(_sre_constants, "GROUPREF_EXISTS", object()):
        return [item for item in av[1:] if item is not None]
    return []


def _star_height(parsed) -> int:
    height = 0
    for op, av in parsed:
        inner = max((_star_height(child) for child in _children(op, av)), default=0)
        if op in _REPEAT_OPS and av[1] > _LARGE_REPEAT:
            inner += 1
        height = max(height, inner)
    return height


def _has_backreference(parsed) -> bool:
    for op, av in parsed:
        if op == _sre_constants.GROUPREF or op == getattr(_sre_constants, "GROUPREF_EXISTS", object()):
            return True
        if any(_has_backreference(child) for child in _children(op, av)):
            return True
    return False


def validate_search_pattern(pattern: str) -> str | None:
    """Return a rejection reason, or ``None`` when the pattern is acceptable."""

    if not isinstance(pattern, str) or not pattern.strip():
        return "search pattern is empty"
    if len(pattern) > MAX_PATTERN_CHARS:
        return f"search pattern is longer than {MAX_PATTERN_CHARS} characters"
    try:
        re.compile(pattern, re.MULTILINE)
        parsed = _sre_parse.parse(pattern)
    except (re.error, RecursionError, OverflowError) as exc:
        return f"search pattern does not compile: {exc}"
    if _has_backreference(parsed):
        return "search pattern uses a backreference"
    if _star_height(parsed) > 1:
        return "search pattern nests unbounded repetition"
    return None


def validate_path_glob(path_glob: str) -> str | None:
    if not isinstance(path_glob, str):
        return "path_glob must be a string"
    if len(path_glob) > MAX_GLOB_CHARS:
        return f"path_glob is longer than {MAX_GLOB_CHARS} characters"
    glob = path_glob.strip().replace("\\", "/")
    if glob.startswith("/") or any(part == ".." for part in glob.split("/")) or "\x00" in glob:
        return "path_glob must be a relative pattern inside the workspace"
    return None


def evidence_shape_errors(items: Iterable[Any], *, field: str = "evidence") -> list[str]:
    """Structural problems worth returning to the model as retry feedback."""

    errors: list[str] = []
    for index, raw in enumerate(items or []):
        item = normalize_evidence_item(raw)
        label = f"{field}[{index}]"
        if item["kind"] == "location":
            if not item["path"]:
                errors.append(f"{label}: location evidence needs a repository-relative path")
            if item["line_start"] < 1 or item["line_end"] < item["line_start"]:
                errors.append(f"{label}: line_start must be >= 1 and line_end >= line_start")
            if len(whitespace_normalize(item["snippet"])) < MIN_SNIPPET_CHARS:
                errors.append(f"{label}: snippet must quote at least {MIN_SNIPPET_CHARS} characters of the cited lines")
        elif item["kind"] == "search":
            reason = validate_search_pattern(item["pattern"]) or validate_path_glob(item["path_glob"])
            if reason:
                errors.append(f"{label}: {reason}")
            if item["expectation"] not in SEARCH_EXPECTATIONS:
                errors.append(f"{label}: expectation must be match or no_match")
        else:
            errors.append(f"{label}: kind must be location or search")
    return errors


# ---------------------------------------------------------------------------
# Location evidence
# ---------------------------------------------------------------------------


def resolve_inside_root(root: str, raw_path: str) -> tuple[str | None, str | None, str]:
    """Return (real path, rejection reason, normalized relative path)."""

    text = str(raw_path or "").strip()
    if not text or "\x00" in text:
        return None, "path is empty or contains a NUL byte", ""
    unified = text.replace("\\", "/")
    if unified.startswith("/") and not (unified == RUNNER_WORKDIR or unified.startswith(RUNNER_WORKDIR + "/")):
        return None, "absolute path outside the workspace", ""
    relative = display_relative_path(unified)
    if not relative or path_has_parent_reference(relative) or relative.startswith("/"):
        return None, "path escapes the workspace", relative
    if any(part == ".git" for part in relative.split("/")):
        return None, "paths inside .git are not evidence", relative
    real_root = os.path.realpath(root)
    candidate = os.path.realpath(os.path.join(real_root, relative))
    try:
        inside = os.path.commonpath([real_root, candidate]) == real_root and candidate != real_root
    except ValueError:
        inside = False
    if not inside:
        return None, "path resolves outside the workspace (symlink escape)", relative
    if not os.path.isfile(candidate):
        return None, "file does not exist in the workspace", relative
    return candidate, None, relative


def _read_window(real_path: str, start: int, end: int) -> tuple[str | None, str | None]:
    try:
        with open(real_path, "rb") as handle:
            head = handle.read(8192)
            if b"\x00" in head:
                return None, "binary file"
            handle.seek(0)
            lines: list[str] = []
            for number, raw in enumerate(handle, start=1):
                if number > end:
                    break
                if number >= start:
                    lines.append(raw[:16384].decode("utf-8", errors="replace"))
    except OSError:
        return None, "file could not be read"
    if not lines:
        return None, "cited lines are beyond the end of the file"
    return "".join(lines), None


def snippet_in_window(snippet: str, window: str) -> bool:
    window_text = whitespace_normalize(window)
    fragments = [whitespace_normalize(part) for part in _ELLIPSIS_RE.split(snippet or "")]
    fragments = [fragment for fragment in fragments if fragment]
    if not fragments or sum(len(fragment) for fragment in fragments) < MIN_SNIPPET_CHARS:
        return False
    position = 0
    for fragment in fragments:
        found = window_text.find(fragment, position)
        if found < 0:
            return False
        position = found + len(fragment)
    return True


def verify_location(item: dict[str, Any], root: EvidenceRoot) -> dict[str, Any]:
    result = dict(item)
    if not root.available:
        return _with_status(result, "unverifiable", root.unavailable_reason or "evidence workspace unavailable")
    start = int(item.get("line_start") or 0)
    end = int(item.get("line_end") or start)
    if start < 1 or end < start:
        return _with_status(result, "rejected", "invalid line range")
    if end - start > MAX_LOCATION_SPAN_LINES:
        return _with_status(result, "rejected", f"line range spans more than {MAX_LOCATION_SPAN_LINES} lines")
    snippet = str(item.get("snippet") or "")
    if len(snippet) > MAX_SNIPPET_CHARS:
        return _with_status(result, "rejected", f"snippet is longer than {MAX_SNIPPET_CHARS} characters")
    real_path, reason, relative = resolve_inside_root(root.root or "", str(item.get("path") or ""))
    result["path"] = relative or result.get("path", "")
    if real_path is None:
        return _with_status(result, "rejected", reason or "invalid path")
    window, reason = _read_window(real_path, max(1, start - SNIPPET_WINDOW_LINES), end + SNIPPET_WINDOW_LINES)
    if window is None:
        return _with_status(result, "not_verified", reason or "cited lines unavailable")
    if snippet_in_window(snippet, window):
        return _with_status(result, "verified", "snippet found at the cited lines")
    return _with_status(result, "not_verified", "snippet not found within three lines of the cited range")


# ---------------------------------------------------------------------------
# Search evidence
# ---------------------------------------------------------------------------


def run_search_batch(
    root: EvidenceRoot,
    searches: list[dict[str, Any]],
    *,
    budget_bytes: int = DEFAULT_SEARCH_BUDGET_BYTES,
    timeout_seconds: float = DEFAULT_SEARCH_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Run validated searches in an isolated interpreter with a hard timeout."""

    request = {
        "root": root.root,
        "files": root.files(),
        "searches": [
            {"id": search["id"], "pattern": search["pattern"], "path_glob": search.get("path_glob") or "**"}
            for search in searches
        ],
        "budget_bytes": int(budget_bytes),
        "max_file_bytes": MAX_FILE_BYTES,
    }
    try:
        completed = subprocess.run(
            [sys.executable, "-I", "-S", str(_SEARCH_WORKER)],
            input=json.dumps(request),
            text=True,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C.UTF-8"},
        )
    except subprocess.TimeoutExpired:
        return {"error": "search timed out", "results": {}}
    except OSError:
        return {"error": "search process could not be started", "results": {}}
    if completed.returncode != 0:
        return {"error": "search process failed", "results": {}}
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return {"error": "search process returned invalid output", "results": {}}
    return payload if isinstance(payload, dict) else {"error": "search process returned invalid output", "results": {}}


def _search_outcome(item: dict[str, Any], batch: dict[str, Any], result_id: str) -> dict[str, Any]:
    result = dict(item)
    if batch.get("error"):
        return _with_status(result, "incomplete", str(batch["error"]))
    outcome = (batch.get("results") or {}).get(result_id)
    if not isinstance(outcome, dict):
        return _with_status(result, "incomplete", "search result missing")
    matches = [str(path) for path in outcome.get("matches") or []]
    match_count = int(outcome.get("match_count") or 0)
    files_scanned = int(outcome.get("files_scanned") or 0)
    result["matched_paths"] = matches
    result["match_count"] = match_count
    result["files_scanned"] = files_scanned
    truncated = bool(batch.get("truncated"))
    if item["expectation"] == "match":
        if match_count > 0:
            return _with_status(result, "verified", "pattern matched workspace files")
        if truncated:
            return _with_status(result, "incomplete", "search byte budget exhausted before a match was found")
        return _with_status(result, "not_verified", "pattern did not match any workspace file")
    if match_count > 0:
        return _with_status(result, "not_verified", "pattern matched workspace files; absence not established")
    if truncated:
        return _with_status(result, "incomplete", "search byte budget exhausted; absence not established")
    if files_scanned == 0:
        return _with_status(result, "not_verified", "no workspace file matched path_glob; absence not established")
    return _with_status(result, "verified", "complete search found no match")


def _with_status(item: dict[str, Any], status: str, reason: str) -> dict[str, Any]:
    item["verified"] = status == "verified"
    item["verification"] = {"status": status, "reason": reason}
    return item


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def verify_evidence(
    items: Iterable[Any],
    root: EvidenceRoot,
    *,
    budget_bytes: int = DEFAULT_SEARCH_BUDGET_BYTES,
    timeout_seconds: float = DEFAULT_SEARCH_TIMEOUT_SECONDS,
    max_items: int = MAX_EVIDENCE_ITEMS,
) -> list[dict[str, Any]]:
    """Verify evidence items; every returned item carries ``verified`` and ``verification``."""

    normalized = [normalize_evidence_item(item) for item in list(items or [])[:max_items]]
    results: list[dict[str, Any] | None] = [None] * len(normalized)
    pending: list[tuple[int, dict[str, Any]]] = []
    for index, item in enumerate(normalized):
        if item["kind"] == "location":
            results[index] = verify_location(item, root)
        elif item["kind"] == "search":
            reason = validate_search_pattern(item["pattern"]) or validate_path_glob(item["path_glob"])
            if item["expectation"] not in SEARCH_EXPECTATIONS:
                reason = reason or "expectation must be match or no_match"
            if reason:
                results[index] = _with_status(dict(item), "rejected", reason)
            elif not root.available:
                results[index] = _with_status(
                    dict(item), "unverifiable", root.unavailable_reason or "evidence workspace unavailable"
                )
            else:
                pending.append((index, item))
        else:
            results[index] = _with_status(dict(item), "rejected", "unknown evidence kind")
    if pending:
        batch = run_search_batch(
            root,
            [{"id": str(index), **item} for index, item in pending],
            budget_bytes=budget_bytes,
            timeout_seconds=timeout_seconds,
        )
        for index, item in pending:
            results[index] = _search_outcome(item, batch, str(index))
    return [item for item in results if item is not None]


def verified_count(items: Iterable[dict[str, Any]], *, kind: str | None = None) -> int:
    return sum(
        1
        for item in items or []
        if isinstance(item, dict) and item.get("verified") is True and (kind is None or item.get("kind") == kind)
    )


def failed_verification_messages(items: Iterable[dict[str, Any]], *, field: str, limit: int = 8) -> list[str]:
    messages: list[str] = []
    for index, item in enumerate(items or []):
        if not isinstance(item, dict) or item.get("verified") is True:
            continue
        verification = item.get("verification") if isinstance(item.get("verification"), dict) else {}
        if verification.get("status") == "unverifiable":
            continue
        target = item.get("path") or item.get("pattern") or ""
        messages.append(f"{field}[{index}] ({item.get('kind')} {str(target)[:120]}): {verification.get('reason')}")
        if len(messages) >= limit:
            break
    return messages


# ---------------------------------------------------------------------------
# Secret-like token masking for stored model text about credential findings
# ---------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_=\-.]{16,}")


def _entropy(token: str) -> float:
    import math

    counts: dict[str, int] = {}
    for character in token:
        counts[character] = counts.get(character, 0) + 1
    length = len(token)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _secret_like(token: str) -> bool:
    classes = sum(
        1 for check in (str.islower, str.isupper, str.isdigit) if any(check(character) for character in token)
    )
    if "/" in token and token.count("/") > 2:
        return False  # paths
    return classes >= 2 and _entropy(token) >= 3.5


def mask_secret_like_tokens(value: Any) -> Any:
    """Mask high-entropy tokens in model text stored for credential findings."""

    if isinstance(value, str):
        return _TOKEN_RE.sub(lambda match: "[REDACTED]" if _secret_like(match.group(0)) else match.group(0), value)
    if isinstance(value, dict):
        return {key: mask_secret_like_tokens(item) for key, item in value.items()}
    if isinstance(value, list):
        return [mask_secret_like_tokens(item) for item in value]
    return value
