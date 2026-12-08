"""Codex cyber access programs (OpenAI Daybreak) for scans.

OpenAI exposes per-request cyber access programs through the official Codex CLI
(``codex exec --cyber-access-program <program>``). Which programs a login may use
for a model is reported by Codex App Server ``model/list`` in
``availableAccessPrograms.cyber``. That list reflects both the model and the
connected account's approval, so open-kritt only ever offers what the provider
itself reports, and never requests a program the provider did not list.

Design rules (fail closed):

* No program configured means the v1.4.1 behaviour: the flag is not passed and
  the provider's default (standard) applies.
* A configured program is passed explicitly on every Codex invocation of the
  scan, re-checked against the latest catalog before each job, and verified
  afterwards against the ``turn_context`` records Codex writes to its session
  log. A missing or different program fails the job without retry.
* Provider refusals keep their existing handling (``cyber_safety_blocked``), and
  ``ENGINE_CYBER_SAFETY_RETRY_COUNT`` still controls retries for them.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

STANDARD_ACCESS_PROGRAM = "standard"
ACCESS_PROGRAMS = ("standard", "daybreak_blue", "daybreak_red")
ACCESS_PROGRAM_LABELS = {
    "standard": "Standard",
    "daybreak_blue": "Daybreak Blue",
    "daybreak_red": "Daybreak Red",
}
ACCESS_PROGRAMS_ENABLED_ENV = "ENGINE_CODEX_ACCESS_PROGRAMS"
# A login whose programs cannot be read keeps its last successful answer this long.
ACCESS_PROGRAM_STALE_ENV = "ENGINE_CODEX_ACCESS_PROGRAM_STALE_SECONDS"
DEFAULT_ACCESS_PROGRAM_STALE_SECONDS = 30 * 60.0
MAX_ACCESS_PROGRAM_STALE_SECONDS = 24 * 60 * 60.0
# Catalog marker: programs of this model that a failed read left undecided.
ACCESS_PROGRAMS_UNKNOWN_KEY = "accessProgramsUnknown"
CONFIGURATION_KEY = "codex_access_program"
CONFIGURATION_CAMEL_KEY = "codexAccessProgram"
MAX_SESSION_FILES = 16
MAX_SESSION_FILE_BYTES = 64 * 1024 * 1024

_CATALOG_ALIASES = {
    "standard": "standard",
    "daybreakblue": "daybreak_blue",
    "daybreak_blue": "daybreak_blue",
    "daybreak-blue": "daybreak_blue",
    "daybreakred": "daybreak_red",
    "daybreak_red": "daybreak_red",
    "daybreak-red": "daybreak_red",
}


def normalize_access_program(value: Any) -> str | None:
    """Map a catalog or user value to the Codex CLI spelling, or ``None``."""

    if not isinstance(value, str):
        return None
    return _CATALOG_ALIASES.get(value.strip().lower())


def access_programs_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Operator kill switch. ``ENGINE_CODEX_ACCESS_PROGRAMS=false`` disables the feature."""

    source = os.environ if env is None else env
    raw = str(source.get(ACCESS_PROGRAMS_ENABLED_ENV, "true")).strip().lower()
    return raw not in {"0", "false", "no", "off"}


def catalog_access_programs(entry: Mapping[str, Any]) -> list[str]:
    """Programs that Codex ``model/list`` reports as usable for this model and login."""

    available = entry.get("availableAccessPrograms") or entry.get("available_access_programs")
    if not isinstance(available, Mapping):
        return []
    raw = available.get("cyber")
    if not isinstance(raw, list):
        return []
    programs = {program for item in raw if (program := normalize_access_program(item))}
    return [program for program in ACCESS_PROGRAMS if program in programs]


def intersect_access_programs(lists: Iterable[Iterable[str]]) -> list[str]:
    """Programs usable by every login. Jobs rotate across logins, so all must allow it."""

    result: set[str] | None = None
    for programs in lists:
        current = set(programs)
        result = current if result is None else result & current
    if not result:
        return []
    return [program for program in ACCESS_PROGRAMS if program in result]


def union_access_programs(lists: Iterable[Iterable[str]]) -> list[str]:
    """Programs usable by at least one login. Account selection routes each job to such a login."""

    result: set[str] = set()
    for programs in lists:
        result |= set(programs)
    return [program for program in ACCESS_PROGRAMS if program in result]


def scan_access_program(scan: Mapping[str, Any]) -> str | None:
    """The program configured on a scan, or ``None`` for the provider default.

    An unrecognised stored value is returned as-is so that the job fails closed
    instead of silently falling back to standard access.
    """

    configuration = scan.get("configuration")
    if not isinstance(configuration, Mapping):
        return None
    value = configuration.get(CONFIGURATION_KEY)
    if value is None:
        value = configuration.get(CONFIGURATION_CAMEL_KEY)
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    return normalize_access_program(value) or str(value)


def access_program_stale_seconds(env: Mapping[str, str] | None = None) -> float:
    """How long a login's last successfully read programs may stand in for a failed read."""

    source = os.environ if env is None else env
    raw = source.get(ACCESS_PROGRAM_STALE_ENV)
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        return DEFAULT_ACCESS_PROGRAM_STALE_SECONDS
    if value != value or value < 0 or value > MAX_ACCESS_PROGRAM_STALE_SECONDS:
        return DEFAULT_ACCESS_PROGRAM_STALE_SECONDS
    return value


def unknown_programs_for_model(models: Any, model: str) -> list[str]:
    """Programs the stored catalog could neither confirm nor rule out for one model.

    Recorded by the catalog refresh when a login's programs could not be read and
    no recent earlier answer exists. It never grants anything: these programs are
    absent from ``accessPrograms``, so a job that needs one waits instead of running.
    """

    if not isinstance(models, list):
        return []
    for entry in models:
        if isinstance(entry, Mapping) and entry.get("id") == model:
            programs = entry.get(ACCESS_PROGRAMS_UNKNOWN_KEY)
            if isinstance(programs, list):
                return [program for program in ACCESS_PROGRAMS if program in programs]
            return []
    return []


def allowed_programs_for_model(models: Any, model: str) -> list[str]:
    """Look up the access programs recorded for one model in a stored catalog."""

    if not isinstance(models, list):
        return []
    for entry in models:
        if isinstance(entry, Mapping) and entry.get("id") == model:
            programs = entry.get("accessPrograms")
            if isinstance(programs, list):
                return [program for program in ACCESS_PROGRAMS if program in programs]
            return []
    return []


def session_evidence(codex_home: str | None, started_at: float) -> dict[str, Any] | None:
    """Read the served model and access program from Codex session ``turn_context`` records.

    Returns ``None`` when no session file was written (for example ``--ephemeral``
    tool-free runs). Only the model, effort and access-program fields are kept.
    """

    if not codex_home:
        return None
    sessions_dir = Path(codex_home) / "sessions"
    if not sessions_dir.is_dir():
        return None
    try:
        paths = sorted(
            (
                path
                for path in sessions_dir.rglob("*.jsonl")
                if path.is_file() and path.stat().st_mtime >= started_at - 5
            ),
            key=lambda path: path.stat().st_mtime,
        )[-MAX_SESSION_FILES:]
    except OSError:
        return None
    models: list[str] = []
    programs: list[str] = []
    turns = 0
    for path in paths:
        try:
            if path.stat().st_size > MAX_SESSION_FILE_BYTES:
                continue
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for line in lines:
            if '"turn_context"' not in line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict) or event.get("type") != "turn_context":
                continue
            payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
            turns += 1
            model = payload.get("model")
            if isinstance(model, str) and model and model not in models:
                models.append(model)
            program = payload.get("cyber_access_program")
            normalized = normalize_access_program(program) if isinstance(program, str) else None
            label = normalized or (str(program) if program is not None else "unreported")
            if label not in programs:
                programs.append(label)
    if not turns:
        return None
    return {"source": "codex_session_turn_context", "turns": turns, "models": models, "cyberAccessPrograms": programs}


def access_program_mismatch(requested: str, evidence: Mapping[str, Any] | None) -> str | None:
    """Describe why session evidence does not prove the requested program, or ``None``."""

    if evidence is None:
        return "Codex wrote no session record, so the access program could not be verified."
    programs = evidence.get("cyberAccessPrograms") or []
    if list(programs) != [requested]:
        return f"Codex session reported cyber access program(s) {programs!r}, expected [{requested!r}]."
    return None
