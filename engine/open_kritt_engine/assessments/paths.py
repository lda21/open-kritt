"""Repository-relative path normalization shared by assessment modules.

Findings cite paths in several shapes: repository-relative (``src/app.py``), the
runner display root (``/workspace/src/app.py``), host job paths from older scans
(``/data/jobs/metadata-12/workspace/src/app.py``) or with a trailing line
suffix (``src/app.py:42``). ``display_relative_path`` maps them to one
repository-relative POSIX form for fingerprints, blocking and coverage. It is
lenient and never touches the filesystem; evidence verification applies its
own strict containment checks on top of it.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

RUNNER_WORKDIR = "/workspace"
_HOST_JOB_PREFIX_RE = re.compile(r"^/(?:.*/)?jobs/metadata-\d+/workspace(?:/|$)")
_LINE_SUFFIX_RE = re.compile(r":(\d+)(?:[-:](\d+))?$")
_LOCATION_RE = re.compile(r"^(?P<path>.+?)(?::(?P<start>\d+)(?:-(?P<end>\d+))?)?$")
_FILE_URI_RE = re.compile(r"^file://")


def display_relative_path(value: Any) -> str:
    """Best-effort repository-relative POSIX path (``""`` when nothing usable remains)."""

    if not isinstance(value, str):
        return ""
    text = value.strip().strip("`'\"")
    if not text:
        return ""
    text = _FILE_URI_RE.sub("", text)
    text = text.replace("\\", "/")
    text = _LINE_SUFFIX_RE.sub("", text)
    if text.startswith(RUNNER_WORKDIR + "/") or text == RUNNER_WORKDIR:
        text = text[len(RUNNER_WORKDIR) :]
    else:
        match = _HOST_JOB_PREFIX_RE.match(text)
        if match:
            text = text[match.end() :]
    text = text.lstrip("/")
    normalized = posixpath.normpath(text) if text else ""
    if normalized in {".", ""}:
        return ""
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def parse_location(value: Any) -> tuple[str, int | None, int | None]:
    """Split ``path:line`` or ``path:start-end`` into (relative path, start, end)."""

    if not isinstance(value, str):
        return "", None, None
    text = value.strip()
    match = _LOCATION_RE.match(text)
    if not match:
        return display_relative_path(text), None, None
    start = int(match.group("start")) if match.group("start") else None
    end = int(match.group("end")) if match.group("end") else start
    return display_relative_path(match.group("path")), start, end


def path_has_parent_reference(relative: str) -> bool:
    return any(part == ".." for part in relative.split("/"))
