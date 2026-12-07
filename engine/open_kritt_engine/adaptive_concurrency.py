"""Resource-aware adaptive concurrency for scan jobs and assessment workers.

A :class:`ConcurrencyController` decides how many units of one pool may run at
the same time, between a configured minimum and the pool's configured maximum.
The engine uses one host-wide ``runners`` controller that every scan job,
post-processing job and assessment job passes through (one budget for the whole
host, not per scan), plus an ``assessment`` controller that only sub-caps the
assessment share:

* **fixed** mode (the default) never limits anything: the target is the
  configured maximum, exactly as before this module existed.
* **adaptive** mode starts at the minimum (slow start; ``ENGINE_ADAPTIVE_INITIAL_WORKERS``
  can start higher) and, once per interval,

  - lowers the target by one while the host or the engine container is under
    pressure (CPU busy, little available memory, memory or I/O stall pressure
    from PSI, the engine container's own CPU or memory stall or memory use
    close to its limit),
  - holds it while a provider throttle backoff is active, the CPU has little
    headroom, recent job latency has degraded, free disk is close to the
    configured floor, or database connections are close to their limit,
  - raises it by one when work is waiting for a slot and none of the above
    applies (additive increase),
  - halves it (multiplicative decrease) on a provider rate-limit, usage-limit
    or capacity throttle reported through :func:`report_throttle`. A burst of
    throttles from parallel jobs within one interval counts as one decrease.

Throttling never fails or retries a unit here: the existing rate-limit paths
still defer the unit, and policy or safety refusals are not throttles. When no
host metric can be read the controller falls back to the configured maximum
(the fixed value), except that an active throttle backoff is kept.
"""

from __future__ import annotations

import collections
import logging
import math
import threading
import time
import weakref
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .host_metrics import HostMetrics, HostMetricsSampler
from .runtime_config import runtime_float, runtime_int, runtime_value

LOGGER = logging.getLogger("open_kritt_engine.concurrency")

MODE_FIXED = "fixed"
MODE_ADAPTIVE = "adaptive"
MODES = (MODE_FIXED, MODE_ADAPTIVE)

MODE_SETTING = "ENGINE_CONCURRENCY_MODE"
SCAN_MIN_SETTING = "ENGINE_ADAPTIVE_MIN_WORKERS"
SCAN_INITIAL_SETTING = "ENGINE_ADAPTIVE_INITIAL_WORKERS"
ASSESSMENT_MIN_SETTING = "ENGINE_ADAPTIVE_MIN_ASSESSMENT_WORKERS"
INTERVAL_SETTING = "ENGINE_ADAPTIVE_INTERVAL_SECONDS"
CPU_HIGH_SETTING = "ENGINE_ADAPTIVE_CPU_HIGH_PERCENT"
CPU_LOW_SETTING = "ENGINE_ADAPTIVE_CPU_LOW_PERCENT"
MEMORY_LOW_SETTING = "ENGINE_ADAPTIVE_MEMORY_LOW_PERCENT"
PRESSURE_HIGH_SETTING = "ENGINE_ADAPTIVE_PRESSURE_HIGH_PERCENT"
THROTTLE_BACKOFF_SETTING = "ENGINE_ADAPTIVE_THROTTLE_BACKOFF"
THROTTLE_COOLDOWN_SETTING = "ENGINE_ADAPTIVE_THROTTLE_COOLDOWN_SECONDS"

ADAPTIVE_SETTINGS = (
    MODE_SETTING,
    SCAN_MIN_SETTING,
    SCAN_INITIAL_SETTING,
    ASSESSMENT_MIN_SETTING,
    INTERVAL_SETTING,
    CPU_HIGH_SETTING,
    CPU_LOW_SETTING,
    MEMORY_LOW_SETTING,
    PRESSURE_HIGH_SETTING,
    THROTTLE_BACKOFF_SETTING,
    THROTTLE_COOLDOWN_SETTING,
)

THROUGHPUT_WINDOW_SECONDS = 600.0
LATENCY_MIN_SAMPLE_SECONDS = 5.0
LATENCY_MIN_SAMPLES = 5
LATENCY_FAST_ALPHA = 0.3
LATENCY_SLOW_ALPHA = 0.05
LATENCY_RATIO_LIMIT = 1.5
DISK_HEADROOM_FACTOR = 1.5
ENGINE_MEMORY_HIGH_FRACTION = 0.90


@dataclass(frozen=True)
class AdaptiveSettings:
    mode: str = MODE_FIXED
    minimum: int = 2
    initial: int = 0  # 0: start at the minimum (slow start)
    interval_seconds: float = 30.0
    cpu_high: float = 0.90
    cpu_low: float = 0.75
    memory_low_fraction: float = 0.10
    pressure_high: float = 20.0
    throttle_backoff: float = 0.5
    throttle_cooldown_seconds: float = 300.0
    disk_floor_bytes: int = 0

    @property
    def adaptive(self) -> bool:
        return self.mode == MODE_ADAPTIVE


def concurrency_mode(data_dir: str | None) -> str:
    raw = str(runtime_value(MODE_SETTING, MODE_FIXED, data_dir=data_dir) or "").strip().lower()
    return raw if raw in MODES else MODE_FIXED


def load_adaptive_settings(
    data_dir: str | None,
    *,
    pool: str = "runners",
    disk_floor_bytes: int = 0,
) -> AdaptiveSettings:
    """Read the live settings; invalid values fall back to their defaults."""

    defaults = AdaptiveSettings()
    minimum_setting = ASSESSMENT_MIN_SETTING if pool == "assessment" else SCAN_MIN_SETTING
    cpu_high = runtime_float(CPU_HIGH_SETTING, 90.0, data_dir=data_dir, minimum=1.0, maximum=100.0) / 100.0
    cpu_low = runtime_float(CPU_LOW_SETTING, 75.0, data_dir=data_dir, minimum=0.0, maximum=100.0) / 100.0
    return AdaptiveSettings(
        mode=concurrency_mode(data_dir),
        minimum=runtime_int(
            minimum_setting, 1 if pool == "assessment" else 2, data_dir=data_dir, minimum=1, maximum=128
        ),
        initial=(
            runtime_int(SCAN_INITIAL_SETTING, 0, data_dir=data_dir, minimum=0, maximum=128)
            if pool != "assessment"
            else 0
        ),
        interval_seconds=runtime_float(INTERVAL_SETTING, 30.0, data_dir=data_dir, minimum=1.0, maximum=3600.0),
        cpu_high=cpu_high,
        cpu_low=min(cpu_low, cpu_high),
        memory_low_fraction=runtime_float(MEMORY_LOW_SETTING, 10.0, data_dir=data_dir, minimum=0.0, maximum=90.0)
        / 100.0,
        pressure_high=runtime_float(PRESSURE_HIGH_SETTING, 20.0, data_dir=data_dir, minimum=0.0, maximum=100.0),
        throttle_backoff=runtime_float(THROTTLE_BACKOFF_SETTING, 0.5, data_dir=data_dir, minimum=0.1, maximum=0.95),
        throttle_cooldown_seconds=runtime_float(
            THROTTLE_COOLDOWN_SETTING,
            defaults.throttle_cooldown_seconds,
            data_dir=data_dir,
            minimum=0.0,
            maximum=86400.0,
        ),
        disk_floor_bytes=max(0, int(disk_floor_bytes)),
    )


class ConcurrencyController:
    """AIMD target for one pool of units; thread-safe."""

    def __init__(
        self,
        name: str,
        *,
        settings_provider: Callable[[], AdaptiveSettings],
        maximum_provider: Callable[[], int],
        sampler: HostMetricsSampler | None = None,
        clock: Callable[[], float] = time.monotonic,
        growth_blockers: Callable[[], list[str]] | None = None,
    ):
        self.name = name
        self.external_growth_blockers = growth_blockers
        self.settings_provider = settings_provider
        self.maximum_provider = maximum_provider
        self.sampler = sampler
        self.clock = clock
        self._lock = threading.Lock()
        self._settings = AdaptiveSettings()
        self._maximum = 0
        self._minimum = 0
        self._target: int | None = None
        self._adaptive_target: int | None = None
        self._state = "starting"
        self._reasons: tuple[str, ...] = ()
        self._in_flight = 0
        self._waiting = 0
        self._waiting_last_interval = 0
        self._next_update = 0.0
        self._cooldown_until = 0.0
        self._last_throttle_decrease = -math.inf
        self._throttle_events = 0
        self._throttle_kinds: collections.Counter[str] = collections.Counter()
        self._completions: collections.deque[float] = collections.deque()
        self._completed_total = 0
        self._latency_fast: float | None = None
        self._latency_slow: float | None = None
        self._latency_samples = 0
        self._last_metrics: HostMetrics | None = None
        register_controller(self)

    # -- dispatch ------------------------------------------------------------------

    def try_acquire(self) -> bool:
        """Take a slot for one unit. Fixed mode never refuses."""

        self.update()
        with self._lock:
            target = self._target if self._target is not None else self._maximum
            if self._settings.adaptive and self._in_flight >= target:
                self._waiting += 1
                return False
            self._in_flight += 1
            return True

    def started(self) -> None:
        """Count a unit that another gate (such as a pool's own slots) already admitted."""

        with self._lock:
            self._in_flight += 1

    def release(self, *, did_work: bool, duration_seconds: float | None = None) -> None:
        now = self.clock()
        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)
            if not did_work:
                return
            self._completed_total += 1
            self._completions.append(now)
            self._trim_completions(now)
            if duration_seconds is not None and duration_seconds >= LATENCY_MIN_SAMPLE_SECONDS:
                self._latency_samples += 1
                if self._latency_fast is None or self._latency_slow is None:
                    self._latency_fast = self._latency_slow = float(duration_seconds)
                else:
                    self._latency_fast += LATENCY_FAST_ALPHA * (duration_seconds - self._latency_fast)
                    self._latency_slow += LATENCY_SLOW_ALPHA * (duration_seconds - self._latency_slow)

    def note_waiting(self) -> None:
        """Record demand that was refused elsewhere (for example a pool's own cap)."""

        with self._lock:
            self._waiting += 1

    @property
    def adaptive(self) -> bool:
        self.update()
        return self._settings.adaptive

    def target(self) -> int:
        self.update()
        with self._lock:
            return self._target if self._target is not None else self._maximum

    # -- signals -------------------------------------------------------------------

    def record_throttle(self, kind: str = "rate_limited", *, source: str | None = None) -> None:
        now = self.clock()
        with self._lock:
            self._throttle_events += 1
            self._throttle_kinds[str(kind or "rate_limited")] += 1
            self._cooldown_until = max(self._cooldown_until, now + self._settings.throttle_cooldown_seconds)
            if not self._settings.adaptive or self._adaptive_target is None:
                return
            if now - self._last_throttle_decrease < self._settings.interval_seconds:
                return
            previous = self._adaptive_target
            self._adaptive_target = max(self._minimum, int(math.floor(previous * self._settings.throttle_backoff)))
            self._target = self._adaptive_target
            self._last_throttle_decrease = now
            self._state = "throttle_backoff"
            self._reasons = (f"provider:{kind}",)
            current = self._adaptive_target
        LOGGER.info(
            "%s concurrency backoff after provider throttle (%s from %s): %s -> %s",
            self.name,
            kind,
            source or "unknown",
            previous,
            current,
        )

    # -- control loop --------------------------------------------------------------

    def update(self, *, force: bool = False) -> None:
        now = self.clock()
        with self._lock:
            if not force and now < self._next_update:
                return
            # Claim this interval before reading inputs so concurrent callers skip.
            self._next_update = now + max(1.0, self._settings.interval_seconds)
        try:
            settings = self.settings_provider()
        except Exception:  # noqa: BLE001 - keep the last settings
            settings = self._settings
        try:
            maximum = max(0, int(self.maximum_provider()))
        except Exception:  # noqa: BLE001 - keep the last known ceiling
            maximum = self._maximum
        metrics = None
        if settings.adaptive and self.sampler is not None:
            try:
                metrics = self.sampler.sample()
            except Exception:  # noqa: BLE001 - treated as unavailable metrics
                metrics = None
        with self._lock:
            self._apply(now, settings, maximum, metrics)

    def _apply(self, now: float, settings: AdaptiveSettings, maximum: int, metrics: HostMetrics | None) -> None:
        self._settings = settings
        self._next_update = now + max(1.0, settings.interval_seconds)
        self._maximum = maximum
        self._minimum = min(max(1, settings.minimum), maximum) if maximum > 0 else 0
        self._last_metrics = metrics
        self._trim_completions(now)
        waiting = self._waiting
        self._waiting_last_interval = waiting
        self._waiting = 0

        if maximum <= 0:
            self._target, self._state, self._reasons = 0, "disabled", ()
            return
        if not settings.adaptive:
            self._adaptive_target = None
            self._target, self._state, self._reasons = maximum, MODE_FIXED, ()
            return

        starting = self._adaptive_target is None
        if starting:
            initial = settings.initial or self._minimum
            self._adaptive_target = initial
        current = min(max(self._adaptive_target, self._minimum), maximum)
        in_backoff = now < self._cooldown_until

        if starting and metrics is not None and metrics.usable:
            # The first evaluation only places the target; decisions start next interval.
            self._state, self._reasons = "starting", ()
        elif metrics is None or not metrics.usable:
            # Fail safe: the configured fixed value, unless a provider backoff is active.
            current = current if in_backoff else maximum
            self._state, self._reasons = "fallback_no_metrics", ("host metrics unavailable",)
        else:
            pressure = self._pressure_reasons(metrics, settings)
            if pressure:
                severe = (
                    metrics.memory_available_fraction is not None
                    and metrics.memory_available_fraction < settings.memory_low_fraction / 2
                )
                current = int(math.floor(current * 0.75)) if severe else current - 1
                self._state, self._reasons = "pressure", tuple(pressure)
            elif in_backoff:
                self._state, self._reasons = "throttle_backoff", ("provider throttle cooldown",)
            elif waiting > 0 or self._in_flight >= current:
                blockers = self._growth_blockers(metrics, settings)
                if blockers:
                    self._state, self._reasons = "holding", tuple(blockers)
                elif waiting > 0 and self._in_flight >= current and current < maximum:
                    current += 1
                    self._state, self._reasons = "growing", ("work waiting for a slot",)
                else:
                    self._state, self._reasons = "steady", ()
            else:
                self._state, self._reasons = "steady", ()

        current = min(max(current, self._minimum), maximum)
        self._adaptive_target = current
        self._target = current

    @staticmethod
    def _pressure_reasons(metrics: HostMetrics, settings: AdaptiveSettings) -> list[str]:
        reasons = []
        cpu = metrics.cpu_utilization
        if cpu is not None and cpu >= settings.cpu_high:
            reasons.append(f"cpu {cpu:.0%} >= {settings.cpu_high:.0%}")
        memory = metrics.memory_available_fraction
        if memory is not None and memory < settings.memory_low_fraction:
            reasons.append(f"memory available {memory:.0%} < {settings.memory_low_fraction:.0%}")
        if settings.pressure_high > 0:
            for label, value in (
                ("memory stall", metrics.memory_pressure),
                ("io stall", metrics.io_pressure),
                ("engine container cpu stall", metrics.engine_cpu_pressure),
                ("engine container memory stall", metrics.engine_memory_pressure),
            ):
                if value is not None and value >= settings.pressure_high:
                    reasons.append(f"{label} {value:.1f}%")
        engine_memory = metrics.engine_memory_used_fraction
        if engine_memory is not None and engine_memory >= ENGINE_MEMORY_HIGH_FRACTION:
            reasons.append(f"engine container memory {engine_memory:.0%} of its limit")
        return reasons

    def _growth_blockers(self, metrics: HostMetrics, settings: AdaptiveSettings) -> list[str]:
        blockers = []
        cpu = metrics.cpu_utilization
        if cpu is not None and cpu >= settings.cpu_low:
            blockers.append(f"cpu {cpu:.0%} >= {settings.cpu_low:.0%}")
        if self._latency_degraded():
            blockers.append("job latency rising")
        if (
            settings.disk_floor_bytes > 0
            and metrics.disk_free_bytes is not None
            and metrics.disk_free_bytes < settings.disk_floor_bytes * DISK_HEADROOM_FACTOR
        ):
            blockers.append("free disk close to the configured floor")
        if self.external_growth_blockers is not None:
            try:
                blockers.extend(self.external_growth_blockers())
            except Exception:  # noqa: BLE001 - an unreadable signal never blocks
                pass
        return blockers

    def _latency_degraded(self) -> bool:
        if self._latency_samples < LATENCY_MIN_SAMPLES or not self._latency_slow:
            return False
        return bool(self._latency_fast and self._latency_fast > LATENCY_RATIO_LIMIT * self._latency_slow)

    def _trim_completions(self, now: float) -> None:
        cutoff = now - THROUGHPUT_WINDOW_SECONDS
        while self._completions and self._completions[0] < cutoff:
            self._completions.popleft()

    # -- monitoring ------------------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        now = self.clock()
        with self._lock:
            self._trim_completions(now)
            window_minutes = THROUGHPUT_WINDOW_SECONDS / 60.0
            return {
                "pool": self.name,
                "mode": self._settings.mode,
                "state": self._state,
                "reasons": list(self._reasons),
                "target": self._target if self._target is not None else self._maximum,
                "minimum": self._minimum,
                "maximum": self._maximum,
                "running": self._in_flight,
                "waiting": max(self._waiting, self._waiting_last_interval),
                "completed_total": self._completed_total,
                "jobs_per_minute": round(len(self._completions) / window_minutes, 3),
                "latency_recent_seconds": round(self._latency_fast, 1) if self._latency_fast is not None else None,
                "latency_baseline_seconds": round(self._latency_slow, 1) if self._latency_slow is not None else None,
                "throttle_events": self._throttle_events,
                "throttle_events_by_kind": dict(self._throttle_kinds),
                "backoff_active": now < self._cooldown_until,
                "backoff_remaining_seconds": round(max(0.0, self._cooldown_until - now), 1),
            }


_CONTROLLERS: weakref.WeakSet[ConcurrencyController] = weakref.WeakSet()
_CONTROLLERS_LOCK = threading.Lock()


def register_controller(controller: ConcurrencyController) -> None:
    with _CONTROLLERS_LOCK:
        _CONTROLLERS.add(controller)


def report_throttle(kind: str | None, *, source: str | None = None) -> None:
    """Tell every live controller that the provider throttled a unit (never raises).

    Call it only for rate-limit, usage-limit or capacity throttles; never for
    policy or safety refusals, which are failures and are not retried.
    """

    try:
        with _CONTROLLERS_LOCK:
            controllers = list(_CONTROLLERS)
        for controller in controllers:
            controller.record_throttle(kind or "rate_limited", source=source)
    except Exception:  # noqa: BLE001 - signalling must never affect the unit
        LOGGER.debug("throttle signal failed", exc_info=True)


class SlotGuard:
    """``with`` helper: acquire a controller slot or skip the unit."""

    def __init__(self, controller: ConcurrencyController | None):
        self.controller = controller
        self.acquired = False
        self.did_work = False
        self._started = 0.0

    def __enter__(self) -> SlotGuard:
        self._started = self.controller.clock() if self.controller is not None else 0.0
        self.acquired = self.controller is None or self.controller.try_acquire()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.controller is not None and self.acquired:
            self.controller.release(
                did_work=bool(self.did_work and exc_type is None),
                duration_seconds=self.controller.clock() - self._started,
            )
