"""Optional, redacted per-attempt harness transcripts and secret redaction.

Transcripts are disabled by default. When ``ENGINE_PERSIST_JOB_TRANSCRIPTS`` is
enabled, the raw harness output of every model attempt is written to
``<data_dir>/job-transcripts/scan-<id>/<kind>-<job>-attempt-<n>.log`` with mode
0600, after secret redaction and a size cap. The directory is removed by the
engine's periodic artifact cleanup once the owning scan is no longer retained
and the transcripts are older than ``ENGINE_JOB_TRANSCRIPT_RETENTION_DAYS``.
"""

from __future__ import annotations

import logging
import math
import os
import re
import shutil
import threading
import time
from collections import Counter
from collections.abc import Iterable, Mapping
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .runtime_config import runtime_bool, runtime_float, runtime_int

LOGGER = logging.getLogger("open_kritt_engine.job_transcripts")

JOB_TRANSCRIPT_DIR = "job-transcripts"
PERSIST_TRANSCRIPTS_ENV = "ENGINE_PERSIST_JOB_TRANSCRIPTS"
TRANSCRIPT_MAX_BYTES_ENV = "ENGINE_JOB_TRANSCRIPT_MAX_BYTES"
TRANSCRIPT_RETENTION_DAYS_ENV = "ENGINE_JOB_TRANSCRIPT_RETENTION_DAYS"
DEFAULT_TRANSCRIPT_MAX_BYTES = 20 * 1024 * 1024
MIN_TRANSCRIPT_MAX_BYTES = 4 * 1024
MAX_TRANSCRIPT_MAX_BYTES = 512 * 1024 * 1024
DEFAULT_TRANSCRIPT_RETENTION_DAYS = 7.0
TRUNCATION_MARKER = "\n[... transcript truncated at {limit} bytes by open-kritt ...]\n"
REDACTED = "[REDACTED]"

# Environment variable names whose values are always treated as secrets.
KNOWN_SECRET_ENV_NAMES = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "AZURE_DEVOPS_PAT",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CODEX_API_KEY",
        "CURSOR_API_KEY",
        "CURSOR_AUTH_TOKEN",
        "DATABASE_URL",
        "DEEPSEEK_API_KEY",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "OPENROUTER_API_KEY",
        "XAI_API_KEY",
    }
)
_SECRET_ENV_NAME_RE = re.compile(r"(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|AUTH)", re.I)
_MIN_SECRET_VALUE_CHARS = 8
_NON_SECRET_VALUES = frozenset({"true", "false", "enabled", "disabled", "default"})

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Authorization headers and bearer tokens.
    (re.compile(r"(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1\2" + REDACTED),
    # OpenAI/Anthropic/OpenRouter style keys: sk-..., sk-ant-..., sk-or-v1-..., sk-proj-...
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"), REDACTED),
    # Other common provider and forge token formats.
    (re.compile(r"\bxai-[A-Za-z0-9_-]{20,}"), REDACTED),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"), REDACTED),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"), REDACTED),
    # Azure DevOps Personal Access Tokens: the 84-character format (with the
    # "AZDO" signature) and the legacy 52-character base32 format.
    (re.compile(r"\b[A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4}\b"), REDACTED),
    (re.compile(r"\b[a-z2-7]{52}\b"), REDACTED),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), REDACTED),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"), REDACTED),
    # JSON Web Tokens (OAuth access tokens are commonly JWTs).
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), REDACTED),
    # Credentials embedded in URLs: scheme://user:password@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,30}://[^\s/:@\"']{1,256}:)[^\s/@\"']{1,256}@"), r"\1" + REDACTED + "@"),
    # PEM private keys.
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
        "-----BEGIN PRIVATE KEY-----" + REDACTED + "-----END PRIVATE KEY-----",
    ),
)
# The key prefix is bounded so long base64/hex runs cannot cause quadratic backtracking.
_ASSIGNED_SECRET_RE = re.compile(
    r"(?i)\b(?P<key>[A-Za-z0-9_.-]{0,40}?(?:key|token|secret|password|passwd|credential|auth)s?)"
    r"(?P<sep>[\"']?\s*[:=]\s*[\"']?)"
    r"(?P<value>[A-Za-z0-9._~+/=-]{16,})"
)
# Connection-string credentials (ADO.NET, ODBC, Azure Storage/Service Bus style):
# ``Password=...;``, ``Pwd=...``, ``AccountKey=...``, ``SharedAccessKey=...``. The key
# must not follow an identifier character or a dot, so assignments in source code
# such as ``user.Password = hash;`` are left alone; placeholders (``{...}``,
# ``${...}``, ``<...>``, ``%s``, ``***``) are kept because they carry no secret.
_CONNECTION_STRING_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.$])(?P<key>password|pwd|accountkey|sharedaccesskey)(?P<sep>=)"
    r"(?![\s;\"'$%{<*\[])(?P<value>[^;\"'\s]{1,512})"
)
# Quoted settings-file credentials: ``"Password": "..."``. Placeholders are kept.
_QUOTED_PASSWORD_RE = re.compile(
    r"(?i)(?P<key>[\"'](?:[A-Za-z0-9_.-]{0,40}?)(?:password|passwd|pwd)[\"']\s*:\s*[\"'])"
    r"(?![$%{<*\[])(?P<value>[^\"'\s]{1,512})(?=[\"'])"
)
# Azure shared access signatures: the ``sig`` query parameter of a SAS URL or token.
_SAS_SIGNATURE_RE = re.compile(r"(?i)(?P<key>(?:^|[?&;\s\"'])sig=)(?P<value>[A-Za-z0-9%/+=_-]{16,})")
_TRANSCRIPT_LOCK = threading.Lock()
# Secrets that exist only in engine memory (for example the decrypted Azure DevOps
# token while a repository is fetched). They are redacted like environment secrets.
_RUNTIME_SECRET_VALUES: set[str] = set()
_RUNTIME_SECRET_LOCK = threading.Lock()


def register_runtime_secret(*values: str) -> None:
    """Add in-memory secret values (and nothing else) to every redaction."""

    with _RUNTIME_SECRET_LOCK:
        for value in values:
            if isinstance(value, str) and len(value.strip()) >= _MIN_SECRET_VALUE_CHARS:
                _RUNTIME_SECRET_VALUES.add(value.strip())


def runtime_secret_values() -> set[str]:
    with _RUNTIME_SECRET_LOCK:
        return set(_RUNTIME_SECRET_VALUES)


def redact_runtime_secrets(text: str) -> str:
    """Replace only registered in-memory secret values (used on model prompts)."""

    if not isinstance(text, str) or not text:
        return text
    redacted = text
    for value in sorted(runtime_secret_values(), key=len, reverse=True):
        if value in redacted:
            redacted = redacted.replace(value, REDACTED)
    return redacted


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def looks_high_entropy(value: str, *, minimum_length: int = 16) -> bool:
    """Heuristic for generated tokens: long, mixed character classes, high entropy."""

    if len(value) < minimum_length:
        return False
    classes = sum(
        (
            any(character.islower() for character in value),
            any(character.isupper() for character in value),
            any(character.isdigit() for character in value),
        )
    )
    if classes < 2:
        return False
    return _shannon_entropy(value) >= 3.5


def secret_values_from_env(env: Mapping[str, Any] | None, *, include_process_env: bool = True) -> set[str]:
    """Collect secret values from a job environment (and known engine secrets)."""

    values: set[str] = set()

    def add(name: str, value: Any) -> None:
        if not isinstance(value, str):
            return
        candidate = value.strip()
        if len(candidate) < _MIN_SECRET_VALUE_CHARS or candidate.lower() in _NON_SECRET_VALUES:
            return
        if name in KNOWN_SECRET_ENV_NAMES or _SECRET_ENV_NAME_RE.search(name):
            values.add(candidate)

    for name, value in (env or {}).items():
        add(str(name), value)
    if include_process_env:
        for name in KNOWN_SECRET_ENV_NAMES:
            add(name, os.environ.get(name))
        values |= runtime_secret_values()
    return values


def _redact_assigned(match: re.Match[str]) -> str:
    value = match.group("value")
    if not looks_high_entropy(value):
        return match.group(0)
    return f"{match.group('key')}{match.group('sep')}{REDACTED}"


def redact_secrets(text: str, *, secret_values: Iterable[str] = ()) -> str:
    """Remove credentials from free text.

    Redacts literal values of known secrets, bearer/basic credentials, common
    API-key formats, credentials embedded in URLs, private keys, connection-string
    passwords and account keys, quoted settings-file passwords, Azure SAS
    signatures and long high-entropy values assigned to key/token/secret-like names.
    """

    if not text:
        return text or ""
    redacted = text
    values = {value for value in secret_values if value} | runtime_secret_values()
    for value in sorted(values, key=len, reverse=True):
        if len(value) >= _MIN_SECRET_VALUE_CHARS and value in redacted:
            redacted = redacted.replace(value, REDACTED)
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    for pattern in (_CONNECTION_STRING_SECRET_RE, _QUOTED_PASSWORD_RE, _SAS_SIGNATURE_RE):
        redacted = pattern.sub(_redact_keyed_value, redacted)
    return _ASSIGNED_SECRET_RE.sub(_redact_assigned, redacted)


def _redact_keyed_value(match: re.Match[str]) -> str:
    prefix = match.group(0)[: match.start("value") - match.start(0)]
    return f"{prefix}{REDACTED}"


def redact_json_secrets(value: Any, *, secret_values: Iterable[str] = ()) -> Any:
    """Return a copy of a JSON-like value with :func:`redact_secrets` applied to every string.

    Object keys, numbers and booleans are kept, so a stored finding keeps its file,
    line and field names; only secret values inside string fields are masked.
    """

    values = tuple(secret_values)
    if isinstance(value, str):
        return redact_secrets(value, secret_values=values)
    if isinstance(value, Mapping):
        return {key: redact_json_secrets(item, secret_values=values) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [redact_json_secrets(item, secret_values=values) for item in value]
    return value


def transcripts_enabled(data_dir: str | None = None) -> bool:
    return runtime_bool(PERSIST_TRANSCRIPTS_ENV, False, data_dir=data_dir)


def transcript_max_bytes(data_dir: str | None = None) -> int:
    return runtime_int(
        TRANSCRIPT_MAX_BYTES_ENV,
        DEFAULT_TRANSCRIPT_MAX_BYTES,
        data_dir=data_dir,
        minimum=MIN_TRANSCRIPT_MAX_BYTES,
        maximum=MAX_TRANSCRIPT_MAX_BYTES,
    )


def transcript_retention_seconds(data_dir: str | None = None) -> float:
    days = runtime_float(
        TRANSCRIPT_RETENTION_DAYS_ENV,
        DEFAULT_TRANSCRIPT_RETENTION_DAYS,
        data_dir=data_dir,
        minimum=0.0,
        maximum=3650.0,
    )
    return days * 86400.0


_SAFE_NAME_RE = re.compile(r"[^a-z0-9_]+")


def _safe_component(value: Any, fallback: str) -> str:
    text = _SAFE_NAME_RE.sub("_", str(value or "").strip().lower()).strip("_")
    return text[:64] or fallback


def transcript_relative_path(
    *,
    scan_id: int | None,
    assessment_id: int | None,
    job_kind: str,
    job_id: int | None,
    attempt: int | None,
) -> Path:
    if scan_id is not None:
        owner = f"scan-{int(scan_id)}"
    elif assessment_id is not None:
        owner = f"assessment-{int(assessment_id)}"
    else:
        owner = "unscoped"
    job = str(int(job_id)) if job_id is not None else "unknown"
    attempt_number = str(int(attempt)) if attempt is not None else "0"
    filename = f"{_safe_component(job_kind, 'job')}-{job}-attempt-{attempt_number}.log"
    return Path(JOB_TRANSCRIPT_DIR) / owner / filename


def _output_sections(output: Any) -> list[tuple[str, str]]:
    if output is None:
        return []
    if isinstance(output, str):
        return [("stdout", output)]
    sections = [
        ("stdout", str(getattr(output, "stdout", "") or "")),
        ("stderr", str(getattr(output, "stderr", "") or "")),
    ]
    files = getattr(output, "files", None) or {}
    if isinstance(files, Mapping):
        for name, contents in sorted(files.items()):
            sections.append((f"file {name}", str(contents or "")))
    return sections


def render_transcript(
    output: Any,
    *,
    header: Mapping[str, Any],
    secret_values: Iterable[str] = (),
    max_bytes: int = DEFAULT_TRANSCRIPT_MAX_BYTES,
) -> bytes:
    """Render redacted, size-capped transcript bytes for one attempt."""

    lines = [f"# {key}: {value}" for key, value in header.items() if value is not None]
    parts = ["\n".join(lines)]
    for name, contents in _output_sections(output):
        parts.append(f"\n===== {name} =====\n{contents}")
    text = "\n".join(parts) + "\n"
    # Pre-bound the input so redaction stays cheap on very large outputs. The
    # final cut below is far inside this bound, so a secret split here can
    # never survive into the written transcript.
    pre_bound = max_bytes * 2
    pre_truncated = len(text) > pre_bound
    if pre_truncated:
        text = text[:pre_bound]
    redacted = redact_secrets(text, secret_values=secret_values).encode("utf-8", errors="replace")
    if len(redacted) <= max_bytes and not pre_truncated:
        return redacted
    marker = TRUNCATION_MARKER.format(limit=max_bytes).encode("utf-8")
    keep = max(0, max_bytes - len(marker))
    return redacted[:keep].decode("utf-8", errors="ignore").encode("utf-8") + marker


def persist_job_transcript(
    data_dir: str | None,
    output: Any,
    *,
    scan_id: int | None,
    assessment_id: int | None = None,
    job_kind: str,
    job_id: int | None,
    attempt: int | None,
    header: Mapping[str, Any] | None = None,
    env: Mapping[str, Any] | None = None,
    max_bytes: int | None = None,
) -> str | None:
    """Write one redacted transcript (mode 0600) and return its data-dir-relative path.

    Returns ``None`` when there is nothing to write or the write fails; never raises.
    """

    if not data_dir or output is None:
        return None
    try:
        relative = transcript_relative_path(
            scan_id=scan_id,
            assessment_id=assessment_id,
            job_kind=job_kind,
            job_id=job_id,
            attempt=attempt,
        )
        limit = max_bytes if max_bytes is not None else transcript_max_bytes(data_dir)
        body = render_transcript(
            output,
            header={
                "open-kritt job transcript": "redacted",
                "written_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "job_kind": job_kind,
                "job_id": job_id,
                "attempt": attempt,
                **dict(header or {}),
            },
            secret_values=secret_values_from_env(env),
            max_bytes=limit,
        )
        root = Path(data_dir)
        target = root / relative
        with _TRANSCRIPT_LOCK:
            for directory in (root / JOB_TRANSCRIPT_DIR, target.parent):
                directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                if directory.is_symlink():
                    raise OSError(f"refusing to write transcripts through a symlink: {directory}")
                directory.chmod(0o700)
            tmp_path = target.with_name(f".{target.name}.{os.getpid()}.{threading.get_ident()}.tmp")
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(tmp_path, flags, 0o600)
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(body)
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, target)
            except BaseException:
                with suppress(OSError):
                    os.unlink(tmp_path)
                raise
        return relative.as_posix()
    except Exception:  # noqa: BLE001 - transcripts are best effort and must never fail a job
        LOGGER.warning("could not persist job transcript for %s job %s", job_kind, job_id, exc_info=True)
        return None


_TRANSCRIPT_OWNER_RE = re.compile(r"(scan|assessment)-(\d+)")


def cleanup_job_transcripts(
    data_dir: str | None,
    *,
    retained_scan_ids: set[int],
    retention_seconds: float,
    minimum_age_seconds: float = 0,
    now: float | None = None,
    quarantine: list[Path] | None = None,
) -> int:
    """Remove transcript directories that fell out of retention.

    A ``scan-<id>`` directory is kept while the scan is retained by the normal
    artifact cleanup (active, or recently paused/failed/stopped). Otherwise it
    is removed once its newest write is older than ``retention_seconds`` (and
    at least ``minimum_age_seconds``). Other owners (assessments) are removed
    on age alone. Returns the number of removed directories.
    """

    if not data_dir:
        return 0
    root = Path(data_dir) / JOB_TRANSCRIPT_DIR
    if not root.is_dir() or root.is_symlink():
        return 0
    checked_at = time.time() if now is None else now
    age_limit = max(float(retention_seconds), float(minimum_age_seconds), 0.0)
    removed = 0
    try:
        children = list(root.iterdir())
    except OSError as exc:
        LOGGER.warning("could not inspect transcript directory %s: %s", root, exc)
        return 0
    for child in children:
        match = _TRANSCRIPT_OWNER_RE.fullmatch(child.name)
        if match is None:
            continue
        if match.group(1) == "scan" and int(match.group(2)) in retained_scan_ids:
            continue
        try:
            age = checked_at - child.lstat().st_mtime
        except OSError:
            continue
        if age < age_limit:
            continue
        removed += int(_remove_tree(child, quarantine=quarantine))
    return removed


def _remove_tree(path: Path, *, quarantine: list[Path] | None) -> bool:
    try:
        if quarantine is not None:
            trash = path.parent / ".open-kritt-trash"
            trash.mkdir(mode=0o700, exist_ok=True)
            target = trash / f"{path.name}.{time.time_ns()}.{threading.get_ident()}"
            os.replace(path, target)
            quarantine.append(target)
            return True
        if path.is_symlink() or path.is_file():
            path.unlink(missing_ok=True)
        else:
            shutil.rmtree(path)
        return not path.exists()
    except OSError as exc:
        LOGGER.warning("could not remove job transcripts %s: %s", path, exc)
        return False
