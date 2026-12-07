"""Live engine concurrency settings: classification, change and guaranteed restore.

The engine re-reads ``engine-runtime.env`` (in its data directory, path
``ENGINE_RUNTIME_CONFIG_PATH``) on every scheduling decision
(engine/open_kritt_engine/runtime_config.py ``runtime_value``), so keys in that
file are live. The Settings API (``PATCH /api/settings``,
backend/src/lib/runtimeSettings.js) writes the same file but also rewrites the
project ``.env``, cannot express "unset" when restoring, and does not know the
adaptive keys (``ENGINE_CONCURRENCY_MODE``, ``ENGINE_ADAPTIVE_*``). This tool
therefore edits only the runtime file, records the original bytes in a
journal first, and restores them on exit, error, Ctrl-C or SIGTERM (or later
with ``restore``).
"""

from __future__ import annotations

import json
import os
import shlex
import stat
from pathlib import Path
from typing import Callable, Optional

from .cmd import CommandRunner

# Read on each decision by the running engine (no restart needed).
LIVE_SETTINGS = {
    "ENGINE_CONCURRENCY_MODE": "adaptive_concurrency.concurrency_mode (each controller interval)",
    "ENGINE_WORKER_COUNT": "Worker.runtime_worker_count; supervisor adds/stops worker threads every poll",
    "ENGINE_MAX_WORKERS_PER_SCAN": "Worker.runtime_max_workers_per_scan in _reserve_scan",
    "ENGINE_MAX_CONCURRENT_SCANS": "Worker.runtime_max_concurrent_scans in _reserve_scan",
    "ENGINE_ASSESSMENT_WORKERS": "AssessmentScheduler.configured_capacity per unit",
    "ENGINE_WORKERS_PER_ACCOUNT": "workspace._provider_account_worker_limit per root model call",
    "ENGINE_QUEUED_SCANS_FILL_SLOTS": "scan_admission.claim_scan_options per claim",
    "ENGINE_ADAPTIVE_MIN_WORKERS": "load_adaptive_settings (each interval)",
    "ENGINE_ADAPTIVE_INITIAL_WORKERS": "load_adaptive_settings (used when the controller first starts)",
    "ENGINE_ADAPTIVE_MIN_ASSESSMENT_WORKERS": "load_adaptive_settings (each interval)",
    "ENGINE_ADAPTIVE_INTERVAL_SECONDS": "load_adaptive_settings (each interval)",
    "ENGINE_ADAPTIVE_CPU_HIGH_PERCENT": "load_adaptive_settings",
    "ENGINE_ADAPTIVE_CPU_LOW_PERCENT": "load_adaptive_settings",
    "ENGINE_ADAPTIVE_MEMORY_LOW_PERCENT": "load_adaptive_settings",
    "ENGINE_ADAPTIVE_PRESSURE_HIGH_PERCENT": "load_adaptive_settings",
    "ENGINE_ADAPTIVE_DB_CONNECTIONS_HIGH_PERCENT": "EngineConcurrency._database_blockers",
    "ENGINE_ADAPTIVE_THROTTLE_BACKOFF": "load_adaptive_settings",
    "ENGINE_ADAPTIVE_THROTTLE_COOLDOWN_SECONDS": "load_adaptive_settings",
    "ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS": "concurrency_monitor._monitor_loop (next tick)",
    "ENGINE_MEMORY_RESERVE_GB": "Worker.runtime_memory_capacity / _memory_allows_new_runner",
    "ENGINE_SCAN_RUNNER_MEMORY_MB": "hard --memory limit of runners started from now on",
    "ENGINE_SCAN_RUNNER_MEMORY_RESERVATION_MB": "memory budget and --memory-reservation of new runners",
    "ENGINE_MIN_FREE_STORAGE_GB": "Worker._new_scan_container_allowed",
}

# Read once when the engine process starts (or not from the runtime file at all).
RESTART_SETTINGS = {
    "ENGINE_WORKSPACE_SETUP_CONCURRENCY": "Worker.__init__ builds the workspace_setup_slots semaphore once",
    "ENGINE_POLL_SECONDS": "EngineConfig, read at start",
    "ENGINE_DATA_DIR": "EngineConfig, read at start",
    "container CPU/memory limits": "docker compose; needs a container recreation",
    "max_connections": "PostgreSQL server setting; needs a database restart",
}

# The only keys this tool ever writes. ENGINE_WORKERS_PER_ACCOUNT is live but
# deliberately excluded: the tool never changes the per-account gate.
WRITABLE_SETTINGS = frozenset(
    {
        "ENGINE_CONCURRENCY_MODE",
        "ENGINE_WORKER_COUNT",
        "ENGINE_MAX_WORKERS_PER_SCAN",
        "ENGINE_MAX_CONCURRENT_SCANS",
        "ENGINE_ASSESSMENT_WORKERS",
        "ENGINE_QUEUED_SCANS_FILL_SLOTS",
        "ENGINE_ADAPTIVE_MIN_WORKERS",
        "ENGINE_ADAPTIVE_INITIAL_WORKERS",
        "ENGINE_ADAPTIVE_MIN_ASSESSMENT_WORKERS",
        "ENGINE_ADAPTIVE_INTERVAL_SECONDS",
        "ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS",
    }
)

ENGINE_DEFAULTS = {
    "ENGINE_CONCURRENCY_MODE": "fixed",
    "ENGINE_WORKER_COUNT": "2",
    "ENGINE_MAX_WORKERS_PER_SCAN": "0",
    "ENGINE_MAX_CONCURRENT_SCANS": "1",
    "ENGINE_ASSESSMENT_WORKERS": "1",
    "ENGINE_WORKERS_PER_ACCOUNT": "15",
    "ENGINE_SCAN_RUNNER_MEMORY_MB": "1536",
    "ENGINE_MEMORY_RESERVE_GB": "2",
    "ENGINE_MIN_FREE_STORAGE_GB": "20",
    "ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS": "60",
}


class SettingsError(RuntimeError):
    pass


# -- env file text (same rules as engine runtime_config.parse_env_text) ------------------


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        body = value[1:-1]
        if value[0] == '"':
            return body.replace('\\"', '"').replace("\\\\", "\\")
        return body
    return value


def _quote(value: str) -> str:
    value = str(value)
    if not value or any(ch.isspace() for ch in value) or any(ch in value for ch in "\"'#"):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return value


def _line_key(line: str) -> Optional[str]:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.startswith("export "):
        stripped = stripped[len("export ") :].strip()
    if "=" not in stripped:
        return None
    return stripped.split("=", 1)[0].strip() or None


def parse_env(text: str) -> dict:
    values = {}
    for line in (text or "").splitlines():
        key = _line_key(line)
        if key is None:
            continue
        stripped = line.strip()
        if stripped.startswith("export "):
            stripped = stripped[len("export ") :].strip()
        values[key] = _unquote(stripped.split("=", 1)[1].strip())
    return values


def set_keys(text: str, updates: dict) -> str:
    """Set (or with ``None`` remove) keys, keeping every other line as it was."""

    lines = (text or "").splitlines()
    pending = dict(updates)
    out = []
    for line in lines:
        key = _line_key(line)
        if key is not None and key in pending:
            value = pending[key]
            if value is not None and key not in [_line_key(x) for x in out]:
                out.append(f"{key}={_quote(value)}")
            continue
        out.append(line)
    for key, value in pending.items():
        if value is None or key in [_line_key(x) for x in out]:
            continue
        out.append(f"{key}={_quote(value)}")
    return "\n".join(out) + "\n"


def effective_value(key: str, file_values: dict) -> str:
    return str(file_values.get(key, ENGINE_DEFAULTS.get(key, "")))


# -- storage backends ---------------------------------------------------------------


class LocalRuntimeFile:
    """The runtime file through a host path (for example the engine data bind mount)."""

    def __init__(self, path: str):
        self.path = Path(path)

    def describe(self) -> str:
        return str(self.path)

    def read(self) -> Optional[str]:
        try:
            return self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None

    def write(self, text: str) -> None:
        try:
            info = self.path.stat()
            mode, uid, gid = stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid
        except FileNotFoundError:
            mode, uid, gid = 0o600, None, None
        tmp = self.path.with_name(f".{self.path.name}.loadtest.tmp")
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        if uid is not None and hasattr(os, "chown"):
            try:
                os.chown(tmp, uid, gid)
            except PermissionError:
                pass
        os.replace(tmp, self.path)


class DockerRuntimeFile:
    """The runtime file inside the engine container, read and replaced with ``docker exec``."""

    def __init__(self, container: str = "open-kritt-engine", path: str = "/data/engine-runtime.env", runner=None):
        self.container = container
        self.path = path
        self.runner = runner or CommandRunner()

    def describe(self) -> str:
        return f"{self.container}:{self.path}"

    def read(self) -> Optional[str]:
        result = self.runner.run(
            [
                "docker",
                "exec",
                self.container,
                "sh",
                "-c",
                'if [ -f "$1" ]; then cat "$1"; else exit 3; fi',
                "sh",
                self.path,
            ],
            timeout=30,
        )
        if result.returncode == 3:
            return None
        if result.returncode != 0:
            raise SettingsError(f"could not read {self.describe()} (exit {result.returncode})")
        return result.stdout

    def write(self, text: str) -> None:
        script = (
            'set -e; tmp="$(dirname "$1")/.$(basename "$1").loadtest.tmp"; umask 077; cat > "$tmp"; '
            'if [ -f "$1" ]; then chmod --reference="$1" "$tmp" 2>/dev/null || true; chown --reference="$1" "$tmp" 2>/dev/null || true; fi; mv -f "$tmp" "$1"'
        )
        result = self.runner.run(
            ["docker", "exec", "-i", self.container, "sh", "-c", script, "sh", self.path], input_text=text, timeout=30
        )
        if result.returncode != 0:
            raise SettingsError(f"could not write {self.describe()} (exit {result.returncode})")


# -- guard ---------------------------------------------------------------------------


class SettingsGuard:
    """Change live settings with a journal so the original state is always restorable."""

    def __init__(self, store, journal_path: str, *, log: Callable[[str], None] = print):
        self.store = store
        self.journal_path = Path(journal_path)
        self.log = log
        self.original_text: Optional[str] = None
        self.original_existed = False
        self.touched: dict = {}
        self.last_written: Optional[str] = None
        self.started = False
        self.restored = False
        self.restore_result: Optional[dict] = None

    # journal -------------------------------------------------------------------------

    def _save_journal(self) -> None:
        data = {
            "store": self.store.describe(),
            "original_existed": self.original_existed,
            "original_text": self.original_text,
            "touched": self.touched,
            "last_written": self.last_written,
            "restored": self.restored,
        }
        tmp = self.journal_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.journal_path)

    @classmethod
    def from_journal(cls, store, journal_path: str, *, log: Callable[[str], None] = print) -> "SettingsGuard":
        data = json.loads(Path(journal_path).read_text(encoding="utf-8"))
        guard = cls(store, journal_path, log=log)
        guard.original_text = data.get("original_text")
        guard.original_existed = bool(data.get("original_existed"))
        guard.touched = dict(data.get("touched") or {})
        guard.last_written = data.get("last_written")
        guard.restored = bool(data.get("restored"))
        guard.started = True
        return guard

    # lifecycle -----------------------------------------------------------------------

    def begin(self) -> dict:
        if self.journal_path.exists():
            previous = json.loads(self.journal_path.read_text(encoding="utf-8"))
            if not previous.get("restored"):
                raise SettingsError(
                    f"{self.journal_path} holds settings that were never restored; run the restore command first"
                )
        text = self.store.read()
        self.original_existed = text is not None
        self.original_text = text if text is not None else ""
        self.started = True
        self._save_journal()
        return parse_env(self.original_text)

    def current_values(self) -> dict:
        return parse_env(self.store.read() or "")

    def apply(self, updates: dict) -> dict:
        if not self.started:
            raise SettingsError("begin() first")
        bad = sorted(set(updates) - WRITABLE_SETTINGS)
        if bad:
            raise SettingsError(f"refusing to change {', '.join(bad)}: not a live setting this tool manages")
        original_values = parse_env(self.original_text or "")
        for key in updates:
            if key not in self.touched:
                self.touched[key] = original_values.get(key)  # None: absent originally
        self._save_journal()  # record intent before the write
        current = self.store.read() or ""
        new_text = set_keys(current, {k: str(v) for k, v in updates.items()})
        self.store.write(new_text)
        self.last_written = new_text
        self._save_journal()
        return parse_env(new_text)

    def restore(self) -> dict:
        """Put back the original values; idempotent. Returns what was done."""

        if not self.started or self.restored:
            return self.restore_result or {"ok": True, "method": "nothing to restore", "mismatches": []}
        if not self.touched:
            self.restored = True
            self._save_journal()
            self.restore_result = {"ok": True, "method": "no setting was changed", "mismatches": []}
            return self.restore_result
        current = self.store.read()
        if current is not None and self.last_written is not None and current == self.last_written:
            method = "original file restored byte for byte"
            self.store.write(self.original_text or "")
        else:
            method = "touched keys restored (the file was also changed by someone else)"
            self.store.write(set_keys(current or "", dict(self.touched)))
        after = parse_env(self.store.read() or "")
        mismatches = [
            {"key": key, "expected": expected, "found": after.get(key)}
            for key, expected in self.touched.items()
            if after.get(key) != expected
        ]
        self.restored = not mismatches
        self._save_journal()
        self.restore_result = {
            "ok": not mismatches,
            "method": method,
            "mismatches": mismatches,
            "restored": {k: (v if v is not None else "(absent)") for k, v in self.touched.items()},
        }
        self.log(f"settings restore: {method}; {'ok' if not mismatches else 'MISMATCH ' + json.dumps(mismatches)}")
        return self.restore_result


def shell_quote(argv) -> str:
    return " ".join(shlex.quote(str(a)) for a in argv)
