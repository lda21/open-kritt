"""Per-account availability for native provider logins (Codex and Claude subscription accounts).

Jobs rotate across the logins listed in ``ENGINE_CODEX_HOME`` / ``ENGINE_CLAUDE_HOME``.
This module decides which of them may take a new job and learns from what the
provider answers:

* **Enabled** - ``ENGINE_CODEX_DISABLED_HOMES`` / ``ENGINE_CLAUDE_DISABLED_HOMES``
  in the live runtime config (written by Accounts) list logins that must never be
  used. Read at every selection and again when a call is admitted.
* **Entitled** - a job that needs a Codex cyber access program is routed only to a
  login whose own catalog answer (``model_catalog.login_access_programs``) lists that
  program for the model, and that the provider has not refused it on since
  (``ENGINE_ACCOUNT_DENIED_RECHECK_SECONDS``). Unknown counts as not entitled. There
  is no fallback to another program or to standard access: without an entitled
  login the job waits.
* **Usage left** - a login that reports its usage limit (or is inferred to have run
  out, see ``observe_failure``) cools down for ``ENGINE_ACCOUNT_EXHAUSTED_COOLDOWN_SECONDS``.
  Afterwards one job at a time probes it; a success makes it available again.

When no login qualifies, the job is held with ``account_unavailable`` (nothing is
sent) and retried later. ``ENGINE_ACCOUNT_WAIT_MAX_SECONDS`` bounds how long one
model/program combination may wait before the run is paused for a decision.

State is process memory. It holds account homes (paths) but never credentials;
``write_status`` publishes it, without secrets, for the Accounts page.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .harnesses import (
    ACCOUNT_PENDING_RETRY_SECONDS,
    HarnessError,
)
from .runtime_config import runtime_int, runtime_value

LOGGER = logging.getLogger("open_kritt_engine.accounts")

ACCOUNT_PROVIDERS = ("codex", "claude", "gemini", "cursor")
DISABLED_HOMES_SETTINGS = {
    "codex": "ENGINE_CODEX_DISABLED_HOMES",
    "claude": "ENGINE_CLAUDE_DISABLED_HOMES",
    "gemini": "ENGINE_GEMINI_DISABLED_HOMES",
    "cursor": "ENGINE_CURSOR_DISABLED_HOMES",
}
EXHAUSTED_COOLDOWN_SETTING = "ENGINE_ACCOUNT_EXHAUSTED_COOLDOWN_SECONDS"
DEFAULT_EXHAUSTED_COOLDOWN_SECONDS = 15 * 60
DENIED_RECHECK_SETTING = "ENGINE_ACCOUNT_DENIED_RECHECK_SECONDS"
DEFAULT_DENIED_RECHECK_SECONDS = 60 * 60
WAIT_MAX_SETTING = "ENGINE_ACCOUNT_WAIT_MAX_SECONDS"
DEFAULT_WAIT_MAX_SECONDS = 6 * 60 * 60
FAILURE_THRESHOLD_SETTING = "ENGINE_ACCOUNT_FAILURE_THRESHOLD"
DEFAULT_FAILURE_THRESHOLD = 3
MAX_SETTING_SECONDS = 30 * 24 * 60 * 60
# A probe that never reports back (engine restart, workspace failure) frees its slot after this.
PROBE_TIMEOUT_SECONDS = 30 * 60
# A job rerouted to another eligible account is retried after this delay, without a deferral.
ACCOUNT_REROUTE_DELAY_SECONDS = 5.0
# Retries of waiting work recur at most every 10 minutes; a wait not renewed for longer is over.
WAIT_FORGET_SECONDS = 20 * 60
STATUS_FILENAME = "account-status.json"
STATUS_VERSION = 1
MAX_BINDINGS = 4096

ACCOUNT_UNAVAILABLE = "account_unavailable"
ACCOUNT_EXHAUSTED = "account_quota_limited"


@dataclass(frozen=True)
class AccountRequirement:
    """What a job needs from the account it runs on."""

    model: str | None = None
    access_program: str | None = None

    def key(self, provider: str | None) -> tuple[str, str, str]:
        return (str(provider or ""), str(self.model or ""), str(self.access_program or ""))


@dataclass
class AccountBinding:
    """The account chosen for one job workspace, or why none could be chosen."""

    provider: str | None
    home: str | None
    requirement: AccountRequirement | None
    homes: tuple[str, ...] = ()
    data_dir: str | None = None
    wait_message: str | None = None
    probe: bool = False


@dataclass
class _AccountState:
    exhausted_until: float | None = None
    exhausted_reason: str | None = None
    provider_reset_at: float | None = None
    probe_started_at: float | None = None
    denied: dict[tuple[str, str], float] = field(default_factory=dict)
    succeeded: set[tuple[str, str]] = field(default_factory=set)
    last_error_class: str | None = None
    last_error_at: float | None = None
    last_success_at: float | None = None
    rejections: int = 0
    rejected_jobs: set[str] = field(default_factory=set)


def _bounded_seconds(name: str, default: int, data_dir: str | None, *, minimum: int) -> int:
    return runtime_int(name, default, data_dir=data_dir, minimum=minimum, maximum=MAX_SETTING_SECONDS)


def exhausted_cooldown_seconds(data_dir: str | None = None) -> int:
    return _bounded_seconds(EXHAUSTED_COOLDOWN_SETTING, DEFAULT_EXHAUSTED_COOLDOWN_SECONDS, data_dir, minimum=60)


def denied_recheck_seconds(data_dir: str | None = None) -> int:
    return _bounded_seconds(DENIED_RECHECK_SETTING, DEFAULT_DENIED_RECHECK_SECONDS, data_dir, minimum=60)


def wait_max_seconds(data_dir: str | None = None) -> int:
    """Longest wait for an eligible account before the run is paused; 0 waits indefinitely."""

    return _bounded_seconds(WAIT_MAX_SETTING, DEFAULT_WAIT_MAX_SECONDS, data_dir, minimum=0)


def failure_threshold(data_dir: str | None = None) -> int:
    return runtime_int(FAILURE_THRESHOLD_SETTING, DEFAULT_FAILURE_THRESHOLD, data_dir=data_dir, minimum=0, maximum=100)


def _split_list(raw: str | None) -> list[str]:
    text = (raw or "").strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, list):
        return [str(item).strip() for item in parsed if str(item).strip()]
    separator = "," if "," in text else ";" if ";" in text else ":"
    return [part.strip().strip("'\"") for part in text.split(separator) if part.strip().strip("'\"")]


def disabled_homes(provider: str | None, *, data_dir: str | None = None) -> set[str]:
    """Logins switched off in Accounts. Compared both as written and as resolved login homes."""

    setting = DISABLED_HOMES_SETTINGS.get(str(provider or ""))
    if not setting:
        return set()
    raw = runtime_value(setting, "", data_dir=data_dir)
    entries = _split_list(raw)
    result = set(entries)
    for entry in entries:
        path = Path(entry).expanduser()
        result.add(str(path))
        if provider == "codex" and (path / ".codex").exists():
            result.add(str(path / ".codex"))
    return result


def _iso(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _clock_text(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%H:%M UTC")


def _default_entitlements(home: str, data_dir: str | None) -> dict[str, list[str]] | None:
    from .codex_access import access_program_stale_seconds
    from .model_catalog import login_access_programs

    stale = runtime_value("ENGINE_CODEX_ACCESS_PROGRAM_STALE_SECONDS", None, data_dir=data_dir)
    env = {"ENGINE_CODEX_ACCESS_PROGRAM_STALE_SECONDS": stale} if stale is not None else {}
    return login_access_programs(home, max_age_seconds=access_program_stale_seconds(env))


def _access_programs_enabled() -> bool:
    from .codex_access import access_programs_enabled

    return access_programs_enabled()


def requirement_text(requirement: AccountRequirement | None) -> str:
    if requirement is None:
        return "an account with available usage"
    model = f" for {requirement.model}" if requirement.model else ""
    if requirement.access_program:
        return f"an account with {requirement.access_program}{model} and available usage"
    return f"an account{model} with available usage"


class AccountPool:
    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        entitlements: Callable[[str, str | None], dict[str, list[str]] | None] = _default_entitlements,
        programs_enabled: Callable[[], bool] = _access_programs_enabled,
    ):
        self.clock = clock
        self.entitlements = entitlements
        self.programs_enabled = programs_enabled
        self._lock = threading.RLock()
        self._states: dict[tuple[str, str], _AccountState] = {}
        # (provider, model, program) -> [waiting since, last seen waiting]
        self._waiting: dict[tuple[str, str, str], list[float]] = {}
        self._bindings: dict[str, AccountBinding] = {}
        self._data_dir: str | None = None

    # -- state --------------------------------------------------------------------------

    def reset(self) -> None:
        with self._lock:
            self._states.clear()
            self._waiting.clear()
            self._bindings.clear()

    def _state(self, provider: str, home: str) -> _AccountState:
        return self._states.setdefault((provider, home), _AccountState())

    def _cooling(self, state: _AccountState | None, now: float) -> bool:
        return bool(state and state.exhausted_until is not None and now < state.exhausted_until)

    def _probe_busy(self, state: _AccountState | None, now: float) -> bool:
        return bool(
            state and state.probe_started_at is not None and now - state.probe_started_at < PROBE_TIMEOUT_SECONDS
        )

    def _entitled(
        self, provider: str, home: str, requirement: AccountRequirement | None, data_dir: str | None, now: float
    ) -> str | None:
        """``None`` when the login may serve the requirement, else why not (fail closed)."""

        if requirement is None:
            return None
        state = self._states.get((provider, home))
        key = (str(requirement.model or ""), str(requirement.access_program or ""))
        if state is not None:
            until = state.denied.get(key)
            if until is not None:
                if now < until:
                    return "denied"
                state.denied.pop(key, None)
        program = requirement.access_program
        if program is None or provider != "codex":
            return None
        if not self.programs_enabled():
            # The harness refuses every program before sending anything; nothing to route.
            return None
        programs = self.entitlements(home, data_dir)
        if programs is None:
            return "unknown"
        if program not in (programs.get(str(requirement.model or "")) or []):
            return "not_entitled"
        return None

    def candidates(
        self,
        provider: str,
        homes: Iterable[str],
        requirement: AccountRequirement | None,
        *,
        data_dir: str | None = None,
        strict: bool = True,
    ) -> tuple[list[str], set[str], str | None]:
        """Logins that may take a new job now, those of them that would be a probe, and a wait message.

        ``strict`` (every job workspace) never returns a cooling login; tool-free
        generation (``strict=False``) may use one rather than fail. Neither ever
        returns a disabled login or one not entitled to the requirement.
        """

        now = self.clock()
        if data_dir is not None:
            self._data_dir = data_dir
        homes = list(homes)
        disabled = disabled_homes(provider, data_dir=data_dir)
        counts = {"disabled": 0, "not_entitled": 0, "unknown": 0, "exhausted": 0}
        healthy: list[str] = []
        probes: list[str] = []
        cooling: list[str] = []
        next_ready: float | None = None
        with self._lock:
            for home in homes:
                if home in disabled:
                    counts["disabled"] += 1
                    continue
                reason = self._entitled(provider, home, requirement, data_dir, now)
                if reason is not None:
                    counts["unknown" if reason == "unknown" else "not_entitled"] += 1
                    continue
                state = self._states.get((provider, home))
                if self._cooling(state, now):
                    counts["exhausted"] += 1
                    cooling.append(home)
                    until = state.exhausted_until if state else None
                    if until is not None and (next_ready is None or until < next_ready):
                        next_ready = until
                    continue
                if state is not None and state.exhausted_until is not None:
                    # Cooldown over: one job at a time checks whether usage is back.
                    if self._probe_busy(state, now):
                        counts["exhausted"] += 1
                        continue
                    probes.append(home)
                    continue
                healthy.append(home)
            if healthy:
                selected, probe_homes = healthy, set()
            elif probes:
                selected, probe_homes = probes[:1], set(probes[:1])
            elif not strict and cooling:
                selected, probe_homes = cooling, set()
            else:
                selected, probe_homes = [], set()
            key = requirement.key(provider) if requirement is not None else (provider, "", "")
            if selected:
                if not probe_homes:
                    self._waiting.pop(key, None)
                # A probe is not usage returning: the wait (and its maximum) carries on until the
                # probe succeeds (record_success ends it) or fails (the wait is renewed).
                return selected, probe_homes, None
            self._touch_wait(key, now)
        return [], set(), self._wait_message(requirement, len(homes), counts, next_ready)

    def _wait_message(
        self, requirement: AccountRequirement | None, total: int, counts: dict[str, int], next_ready: float | None
    ) -> str:
        parts = []
        if counts["exhausted"]:
            until = f" until about {_clock_text(next_ready)}" if next_ready is not None else ""
            parts.append(f"{counts['exhausted']} out of usage{until}")
        if counts["not_entitled"]:
            program = requirement.access_program if requirement and requirement.access_program else "the model"
            parts.append(f"{counts['not_entitled']} without {program}")
        if counts["unknown"]:
            parts.append(f"{counts['unknown']} with unconfirmed access programs")
        if counts["disabled"]:
            parts.append(f"{counts['disabled']} disabled")
        detail = f" ({total} configured: {', '.join(parts)})" if parts else f" ({total} configured)"
        return f"Waiting for {requirement_text(requirement)}{detail}."

    def claim_probe(self, provider: str, home: str) -> None:
        with self._lock:
            self._state(provider, home).probe_started_at = self.clock()

    def usable(
        self, provider: str, home: str, requirement: AccountRequirement | None, *, data_dir: str | None = None
    ) -> bool:
        """Admission re-check for a login chosen earlier (enabled, entitled, not cooling)."""

        if home in disabled_homes(provider, data_dir=data_dir):
            return False
        now = self.clock()
        with self._lock:
            if self._entitled(provider, home, requirement, data_dir, now) is not None:
                return False
            return not self._cooling(self._states.get((provider, home)), now)

    def has_eligible(
        self, provider: str, homes: Iterable[str], requirement: AccountRequirement | None, *, data_dir: str | None
    ) -> bool:
        """Whether another job for this requirement could start now (without claiming a probe)."""

        now = self.clock()
        disabled = disabled_homes(provider, data_dir=data_dir)
        with self._lock:
            for home in homes:
                if home in disabled or self._entitled(provider, home, requirement, data_dir, now) is not None:
                    continue
                state = self._states.get((provider, home))
                if self._cooling(state, now):
                    continue
                if state is not None and state.exhausted_until is not None and self._probe_busy(state, now):
                    continue
                return True
        return False

    # -- waiting ------------------------------------------------------------------------

    def _touch_wait(self, key: tuple[str, str, str], now: float) -> None:
        entry = self._waiting.get(key)
        if entry is None or now - entry[1] > WAIT_FORGET_SECONDS:
            # A wait nobody renewed for a while (its work was stopped or deleted) starts over.
            self._waiting[key] = [now, now]
        else:
            entry[1] = now

    def note_waiting(self, provider: str | None, requirement: AccountRequirement | None) -> None:
        key = (requirement or AccountRequirement()).key(provider)
        with self._lock:
            self._touch_wait(key, self.clock())

    def wait_exceeded(
        self, provider: str | None, requirement: AccountRequirement | None, *, data_dir: str | None = None
    ) -> bool:
        limit = wait_max_seconds(data_dir)
        if limit <= 0:
            return False
        key = (requirement or AccountRequirement()).key(provider)
        now = self.clock()
        with self._lock:
            entry = self._waiting.get(key)
        return entry is not None and now - entry[1] <= WAIT_FORGET_SECONDS and now - entry[0] >= limit

    def reset_wait(self, provider: str | None, requirement: AccountRequirement | None) -> None:
        key = (requirement or AccountRequirement()).key(provider)
        with self._lock:
            self._waiting.pop(key, None)

    # -- outcomes -----------------------------------------------------------------------

    def mark_exhausted(
        self,
        provider: str,
        home: str,
        reason: str,
        *,
        data_dir: str | None = None,
        provider_retry_after: float | None = None,
    ) -> None:
        now = self.clock()
        with self._lock:
            state = self._state(provider, home)
            state.exhausted_until = now + exhausted_cooldown_seconds(data_dir)
            state.exhausted_reason = reason
            state.provider_reset_at = now + provider_retry_after if provider_retry_after else None
            state.probe_started_at = None
            state.rejections = 0
            state.rejected_jobs.clear()
        LOGGER.warning(
            "%s account is out of usage (%s); not used for new jobs for %ss, then probed with one job",
            provider,
            reason,
            exhausted_cooldown_seconds(data_dir),
        )
        self._publish()

    def mark_denied(
        self, provider: str, home: str, requirement: AccountRequirement | None, *, data_dir: str | None = None
    ) -> None:
        if requirement is None:
            return
        with self._lock:
            state = self._state(provider, home)
            key = (str(requirement.model or ""), str(requirement.access_program or ""))
            state.denied[key] = self.clock() + denied_recheck_seconds(data_dir)
            state.probe_started_at = None
        LOGGER.warning(
            "%s account refused %s with access program %s; not used for it for %ss",
            provider,
            requirement.model,
            requirement.access_program or "standard",
            denied_recheck_seconds(data_dir),
        )
        self._publish()

    def record_success(self, provider: str | None, home: str | None, requirement: AccountRequirement | None) -> None:
        if provider not in ACCOUNT_PROVIDERS or not home:
            return
        now = self.clock()
        with self._lock:
            state = self._state(provider, home)
            changed = state.exhausted_until is not None
            state.exhausted_until = None
            state.exhausted_reason = None
            state.provider_reset_at = None
            state.probe_started_at = None
            state.rejections = 0
            state.rejected_jobs.clear()
            state.last_success_at = now
            if requirement is not None:
                state.succeeded.add((str(requirement.model or ""), str(requirement.access_program or "")))
                self._waiting.pop(requirement.key(provider), None)
        if changed:
            LOGGER.info("%s account has usage again and takes new jobs", provider)
            self._publish()

    def _record_error(self, provider: str, home: str, code: str) -> _AccountState:
        state = self._state(provider, home)
        state.last_error_class = code
        state.last_error_at = self.clock()
        if state.probe_started_at is not None and state.exhausted_until is not None:
            # A probe that failed for another reason says nothing; let the next job probe.
            state.probe_started_at = None
        return state

    def observe_failure(
        self, binding: AccountBinding | None, error: HarnessError, *, job_key: str = ""
    ) -> HarnessError:
        """Classify one provider failure for the account it ran on; return the error to raise.

        Never changes a cyber-safety block or a refusal decided before anything was sent.
        Account-level answers become ``account_quota_limited`` (the account is cooled
        down) or ``account_unavailable`` (the account is not used for this model and
        program); either way the job is deferred, with ``reroute`` set when another
        eligible account can take it now.
        """

        if binding is None or not isinstance(error, HarnessError):
            return error
        code = error.code
        if code == "cyber_safety_blocked" or error.preflight:
            return error
        provider, home, requirement = binding.provider, binding.home, binding.requirement
        data_dir = binding.data_dir
        native = provider in ACCOUNT_PROVIDERS and bool(home)
        if not native:
            if code in {"model_access_denied", "access_program_unavailable", "quota_exceeded"}:
                return self._account_wait(binding, error, reason=code)
            return error
        with self._lock:
            state = self._record_error(provider, home, code)
            req_key = (
                (str(requirement.model or ""), str(requirement.access_program or ""))
                if requirement is not None
                else None
            )
            succeeded_before = req_key is not None and req_key in state.succeeded
        if code == "account_quota_limited":
            self.mark_exhausted(provider, home, code, data_dir=data_dir, provider_retry_after=error.retry_after_seconds)
            return self._annotate(binding, error)
        if code == "quota_exceeded":
            self.mark_exhausted(provider, home, code, data_dir=data_dir)
            return self._annotate(
                binding,
                self._converted(
                    error,
                    ACCOUNT_EXHAUSTED,
                    "The model provider reports that this account is out of usage or credits. "
                    "The job is moved to another eligible account or waits for usage to return.",
                ),
            )
        if code == "model_access_denied":
            if succeeded_before or not error.access_denial_explicit:
                # The same model and program worked on this account earlier in this engine's
                # lifetime, or the provider gave no model-specific reason (a bare 403): the
                # account itself stopped serving requests, most likely out of usage.
                reason = "model_access_denied_after_success" if succeeded_before else "model_access_denied_generic"
                self.mark_exhausted(provider, home, reason, data_dir=data_dir)
                return self._annotate(
                    binding,
                    self._converted(
                        error,
                        ACCOUNT_EXHAUSTED,
                        "The model provider refused this account"
                        + (
                            " although it served the same model and access program earlier; "
                            if succeeded_before
                            else " without naming the model; "
                        )
                        + "the account is treated as out of usage and probed again after a cooldown.",
                    ),
                )
            self.mark_denied(provider, home, requirement, data_dir=data_dir)
            return self._account_wait(binding, error, reason=code)
        if code == "access_program_unavailable":
            self.mark_denied(provider, home, requirement, data_dir=data_dir)
            return self._account_wait(binding, error, reason=code)
        if code == "provider_rejected":
            threshold = failure_threshold(data_dir)
            if threshold <= 0:
                return error
            with self._lock:
                state = self._state(provider, home)
                state.rejections += 1
                if job_key:
                    state.rejected_jobs.add(job_key)
                tripped = state.rejections >= threshold and len(state.rejected_jobs) >= min(2, threshold)
            if tripped:
                self.mark_exhausted(provider, home, "repeated_provider_rejections", data_dir=data_dir)
                return self._annotate(
                    binding,
                    self._converted(
                        error,
                        ACCOUNT_EXHAUSTED,
                        f"The model provider rejected {threshold} consecutive requests from different jobs on this "
                        "account; it is treated as out of usage and probed again after a cooldown.",
                    ),
                )
            return error
        self._publish()
        return error

    def _converted(self, error: HarnessError, code: str, message: str) -> HarnessError:
        converted = HarnessError(
            f"{error} (account: {error.code})",
            output=error.output,
            code=code,
            public_message=f"{message} Provider answer: {error.code}.",
            exit_code=error.exit_code,
            harness=error.harness,
            retry_after_seconds=error.retry_after_seconds,
            usage=error.usage,
        )
        converted.original_code = error.code
        return converted

    def _annotate(self, binding: AccountBinding, error: HarnessError) -> HarnessError:
        provider, requirement = binding.provider, binding.requirement
        reroute = bool(binding.homes) and self.has_eligible(
            str(provider), binding.homes, requirement, data_dir=binding.data_dir
        )
        error.reroute = reroute
        if not reroute:
            self.note_waiting(provider, requirement)
        error.wait_exceeded = not reroute and self.wait_exceeded(provider, requirement, data_dir=binding.data_dir)
        error.wait_message = None if reroute else f"Waiting for {requirement_text(requirement)}."
        error.account_provider = provider
        error.account_requirement = requirement
        return error

    def _account_wait(self, binding: AccountBinding, error: HarnessError, *, reason: str) -> HarnessError:
        converted = self._converted(
            error,
            ACCOUNT_UNAVAILABLE,
            f"This account cannot serve this job ({reason}); it is not sent other access. "
            f"The job moves to another eligible account or waits for {requirement_text(binding.requirement)}.",
        )
        if converted.retry_after_seconds is None:
            converted.retry_after_seconds = ACCOUNT_PENDING_RETRY_SECONDS
        return self._annotate(binding, converted)

    def unavailable_error(self, binding: AccountBinding, message: str | None = None) -> HarnessError:
        error = HarnessError(
            message or binding.wait_message or f"Waiting for {requirement_text(binding.requirement)}.",
            code=ACCOUNT_UNAVAILABLE,
            public_message=message or binding.wait_message,
            retry_after_seconds=ACCOUNT_PENDING_RETRY_SECONDS,
        )
        error.preflight = True
        return self._annotate(binding, error)

    # -- bindings -----------------------------------------------------------------------

    def bind(self, job_key: str, binding: AccountBinding) -> None:
        with self._lock:
            if len(self._bindings) >= MAX_BINDINGS:
                self._bindings.pop(next(iter(self._bindings)))
            self._bindings[job_key] = binding

    def binding(self, job_key: str | None) -> AccountBinding | None:
        if not job_key:
            return None
        with self._lock:
            return self._bindings.get(job_key)

    def unbind(self, job_key: str | None) -> None:
        if not job_key:
            return
        with self._lock:
            binding = self._bindings.pop(job_key, None)
            if binding is not None and binding.probe and binding.provider and binding.home:
                state = self._states.get((binding.provider, binding.home))
                if state is not None and state.exhausted_until is not None:
                    state.probe_started_at = None

    # -- status -------------------------------------------------------------------------

    def snapshot(
        self, configured: dict[str, list[str]] | None = None, *, data_dir: str | None = None
    ) -> dict[str, Any]:
        """Per-account state (keyed by home, no credentials) and an aggregate without identifiers."""

        now = self.clock()
        configured = configured or {}
        accounts: list[dict[str, Any]] = []
        summary: dict[str, Any] = {}
        with self._lock:
            homes_by_provider = {provider: list(configured.get(provider) or []) for provider in ACCOUNT_PROVIDERS}
            for provider, home in self._states:
                if home not in homes_by_provider.setdefault(provider, []) and not configured:
                    homes_by_provider[provider].append(home)
            for provider, homes in homes_by_provider.items():
                if not homes:
                    continue
                disabled = disabled_homes(provider, data_dir=data_dir)
                totals = {"configured": len(homes), "enabled": 0, "disabled": 0, "exhausted": 0}
                for home in homes:
                    state = self._states.get((provider, home))
                    enabled = home not in disabled
                    cooling = self._cooling(state, now)
                    totals["enabled" if enabled else "disabled"] += 1
                    totals["exhausted"] += 1 if enabled and cooling else 0
                    programs = self.entitlements(home, data_dir) if provider == "codex" else None
                    entitled = (
                        sorted({program for values in programs.values() for program in values})
                        if programs is not None
                        else None
                    )
                    denied = sorted(
                        f"{model}:{program or 'standard'}"
                        for (model, program), until in (state.denied.items() if state is not None else ())
                        if now < until
                    )
                    accounts.append(
                        {
                            "provider": provider,
                            "path": home,
                            "enabled": enabled,
                            "state": (
                                "disabled"
                                if not enabled
                                else "exhausted"
                                if cooling
                                else "probing"
                                if state is not None and state.exhausted_until is not None
                                else "available"
                            ),
                            "exhaustedUntil": _iso(state.exhausted_until) if cooling and state else None,
                            "exhaustedReason": state.exhausted_reason if state and state.exhausted_until else None,
                            "providerResetAt": _iso(state.provider_reset_at) if state else None,
                            "entitledPrograms": entitled,
                            "deniedPrograms": denied,
                            "lastErrorClass": state.last_error_class if state else None,
                            "lastErrorAt": _iso(state.last_error_at) if state else None,
                            "lastSuccessAt": _iso(state.last_success_at) if state else None,
                        }
                    )
                summary[provider] = totals
            waiting = [
                {
                    "provider": provider,
                    "model": model or None,
                    "program": program or None,
                    "waiting_seconds": round(max(0.0, now - since)),
                }
                for (provider, model, program), (since, last) in sorted(self._waiting.items())
                if now - last <= WAIT_FORGET_SECONDS
            ]
        return {
            "version": STATUS_VERSION,
            "generatedAt": _iso(now),
            "accounts": accounts,
            "summary": summary,
            "waiting": waiting,
            "waitMaxSeconds": wait_max_seconds(data_dir),
            "cooldownSeconds": exhausted_cooldown_seconds(data_dir),
        }

    def availability(self, configured: dict[str, list[str]] | None = None, *, data_dir: str | None = None):
        """Operations view: counts and waits only, no account identifiers or paths."""

        snapshot = self.snapshot(configured, data_dir=data_dir)
        return {
            "by_provider": snapshot["summary"],
            "waiting": snapshot["waiting"],
            "wait_max_seconds": snapshot["waitMaxSeconds"],
            "cooldown_seconds": snapshot["cooldownSeconds"],
        }

    def write_status(self, data_dir: str | None, configured: dict[str, list[str]] | None = None) -> None:
        directory = data_dir or self._data_dir
        if not directory:
            return
        try:
            payload = self.snapshot(configured, data_dir=directory)
            path = Path(directory) / STATUS_FILENAME
            path.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
            try:
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write(json.dumps(payload, sort_keys=True) + "\n")
                os.chmod(temporary, 0o644)
                os.replace(temporary, path)
            finally:
                Path(temporary).unlink(missing_ok=True)
        except Exception:  # noqa: BLE001 - status reporting must never break job routing
            LOGGER.debug("could not write account status", exc_info=True)

    def _publish(self) -> None:
        if self._data_dir:
            configured = _configured_homes_for_status(self._data_dir)
            self.write_status(self._data_dir, configured)


def _configured_homes_for_status(data_dir: str | None) -> dict[str, list[str]]:
    from .workspace import _configured_provider_homes

    result: dict[str, list[str]] = {}
    for provider in ACCOUNT_PROVIDERS:
        try:
            result[provider] = _configured_provider_homes(provider, data_dir=data_dir)
        except Exception:  # noqa: BLE001
            result[provider] = []
    return result


POOL = AccountPool()


def write_account_status(data_dir: str | None) -> None:
    POOL.write_status(data_dir, _configured_homes_for_status(data_dir))


def account_availability(data_dir: str | None) -> dict[str, Any]:
    return POOL.availability(_configured_homes_for_status(data_dir), data_dir=data_dir)


def note_account_wait(
    provider: str | None, requirement: AccountRequirement | None, *, data_dir: str | None = None
) -> bool:
    """Record that work for this requirement waits; return whether it waited longer than allowed."""

    POOL.note_waiting(provider, requirement)
    return POOL.wait_exceeded(provider, requirement, data_dir=data_dir)


def reset_account_wait(provider: str | None, requirement: AccountRequirement | None) -> None:
    POOL.reset_wait(provider, requirement)


ACCOUNT_SIGNALS = ("reroute", "wait_exceeded", "wait_message", "account_provider", "account_requirement")


def carry_account_signals(target: Any, source: Any) -> Any:
    """Copy the account routing decision of a harness error onto the exception that reports it."""

    for name in ACCOUNT_SIGNALS:
        if hasattr(source, name):
            setattr(target, name, getattr(source, name))
    return target
