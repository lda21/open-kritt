"""One measurement tick: host, containers, database, audit events and engine status."""

from __future__ import annotations

import threading
from typing import Callable, Optional

from . import queries
from .stats import parse_ts

THROTTLE_CODES = {"rate_limited", "account_quota_limited", "provider_throttled", "subagent_limited"}
STARVATION_SCAN_STATUSES = {"queued", "pending", "prewarming_cache", "running", "post_processing"}
FINISHED_OVERLAP_SECONDS = 5.0


def is_refusal(event: dict) -> bool:
    if event.get("event") != "attempt_finished":
        return False
    if event.get("outcome") == "blocked" or event.get("error_code") == "cyber_safety_blocked":
        return True
    return event.get("outcome") != "succeeded" and str(event.get("refusal_detected")).lower() == "true"


def is_throttle(event: dict) -> bool:
    return event.get("event") == "attempt_finished" and (
        event.get("outcome") == "rate_limited" or event.get("error_code") in THROTTLE_CODES
    )


def item_key(item_type: str, item_id) -> str:
    return f"{item_type}:{int(item_id)}"


def summarize_items(rows: list) -> dict:
    items = {}
    for row in rows:
        key = item_key(row["item_type"], row["item_id"])
        running = int(row.get("running_steps") or 0) + int(row.get("running_post") or 0)
        status = row.get("status")
        if row["item_type"] == "scan":
            has_work = status in STARVATION_SCAN_STATUSES
        else:
            has_work = status in ("pending", "running") and int(row.get("pending_ready") or 0) > 0
        items[key] = {
            "status": status,
            "running": running,
            "has_queued_work": bool(has_work),
            "pending_ready": row.get("pending_ready"),
            "pending_total": row.get("pending_total"),
            "oldest_ready_at": row.get("oldest_ready_at"),
            "reason": row.get("reason"),
            "deferrals": int(float(row.get("deferrals") or 0)),
            "jobs_started": row.get("jobs_started"),
            "job_limit": row.get("job_limit"),
        }
    return items


def remaining_work(items: dict) -> bool:
    for key, item in items.items():
        status = item.get("status")
        if key.startswith("scan:") and status in (
            "queued",
            "pending",
            "prewarming_cache",
            "running",
            "post_processing",
            "rate_limited",
        ):
            return True
        if key.startswith("assessment:") and status in ("pending", "running"):
            return True
    return False


def status_summary(payload: Optional[dict]) -> Optional[dict]:
    if not payload or not payload.get("available"):
        return None
    status = payload.get("status") or {}
    runners = (status.get("pools") or {}).get("runners") or {}
    assessment = (status.get("pools") or {}).get("assessment") or {}
    return {
        "age_seconds": payload.get("ageSeconds"),
        "stale": payload.get("stale"),
        "mode": status.get("mode"),
        "runners": {
            k: runners.get(k)
            for k in (
                "state",
                "reasons",
                "target",
                "minimum",
                "maximum",
                "running",
                "waiting",
                "jobs_per_minute",
                "throttle_events",
                "throttle_events_by_kind",
                "backoff_active",
                "backoff_remaining_seconds",
            )
        },
        "assessment": {k: assessment.get(k) for k in ("state", "target", "maximum", "running", "waiting")},
        "gates": status.get("provider_account_gates"),
        "engine_running_units": status.get("engine_running_units"),
    }


class Collector:
    def __init__(
        self,
        *,
        psql,
        api,
        host,
        containers,
        scan_ids: list,
        assessment_ids: list,
        clock: Callable[[], float],
        emit_event: Callable[[dict], None] = lambda event: None,
        log: Callable[[str], None] = print,
    ):
        self.psql = psql
        self.api = api
        self.host = host
        self.containers = containers
        self.scan_ids = list(scan_ids)
        self.assessment_ids = list(assessment_ids)
        self.clock = clock
        self.emit_event = emit_event
        self.log = log
        self.finished_cursor: Optional[str] = None
        self.audit_cursor = 0
        self.audit_start_id = 0
        self.finished_seen: set = set()
        self.finished: list = []  # every finished job observed, with observed_at
        self.audit: list = []  # every relevant audit event observed, with observed_at
        self.db_now: Optional[str] = None
        self.errors: dict = {}
        self._runner_thread = None
        self._runner_stop = threading.Event()

    # -- lifecycle -----------------------------------------------------------------------

    def start(self, runner_poll_interval: float = 2.0) -> dict:
        overview = self.psql.query(queries.db_overview())[0]
        self.db_now = overview["db_now"]
        self.finished_cursor = overview["db_now"]
        self.audit_cursor = self.audit_start_id = int(overview.get("audit_max_id") or 0)
        if runner_poll_interval and runner_poll_interval > 0:
            self._runner_stop.clear()

            def loop():
                while not self._runner_stop.wait(runner_poll_interval):
                    try:
                        self.containers.poll()
                    except Exception as exc:  # noqa: BLE001 - keep polling
                        self._error("runner_poll", exc)

            self._runner_thread = threading.Thread(target=loop, name="runner-poll", daemon=True)
            self._runner_thread.start()
        return overview

    def stop(self) -> None:
        self._runner_stop.set()

    def _error(self, source: str, exc: Exception) -> None:
        message = f"{type(exc).__name__}: {str(exc)[:200]}"
        if self.errors.get(source) != message:
            self.log(f"warning: {source} reading failed: {message}")
        self.errors[source] = message

    # -- tick ------------------------------------------------------------------------------

    def tick(self, context: dict) -> dict:
        now = self.clock()
        sample: dict = {"t": now, **context}
        try:
            sample["host"] = self.host.sample()
        except Exception as exc:  # noqa: BLE001
            self._error("host", exc)
            sample["host"] = {}
        try:
            poll = self.containers.poll()
            values = sorted(poll.get("runner_current_bytes") or [])
            sample["runners"] = {
                "count": poll.get("runner_count"),
                "listed": poll.get("runners_listed"),
                "current_max": values[-1] if values else None,
                "current_sum": sum(values) if values else 0,
                "oom_kills_total": self.containers.oom_kills(),
            }
            sample["services"] = poll.get("services")
        except Exception as exc:  # noqa: BLE001
            self._error("containers", exc)
            sample["runners"] = {}
        try:
            overview = self.psql.query(queries.db_overview())[0]
            self.db_now = overview["db_now"]
            sample["db_now"] = self.db_now
            activity = overview.get("activity") or []
            client = sum(int(a.get("n") or 0) for a in activity)
            max_conn = int(overview.get("max_connections") or 0)
            by_app: dict = {}
            for entry in activity:
                by_app.setdefault(entry["app"], {})[entry["state"]] = int(entry["n"])
            sample["db"] = {
                "connections": client,
                "backends_total": overview.get("total_backends"),
                "max_connections": max_conn,
                "connections_pct": (client / max_conn * 100.0) if max_conn else None,
                "by_app": by_app,
            }
        except Exception as exc:  # noqa: BLE001
            self._error("db_overview", exc)
            sample["db"] = {}
        try:
            sample["items"] = summarize_items(self.psql.query(queries.item_state(self.scan_ids, self.assessment_ids)))
        except Exception as exc:  # noqa: BLE001
            self._error("items", exc)
            sample["items"] = {}
        sample["running_units"] = sum(i["running"] for i in sample["items"].values()) if sample["items"] else None
        sample["new_finished"] = self._poll_finished(now)
        audit = self._poll_audit(now)
        sample["new_throttles"] = [
            {"kind": e.get("error_code") or "rate_limited", "id": e["id"]} for e in audit if is_throttle(e)
        ]
        sample["new_refusals"] = [{"id": e["id"], "code": e.get("error_code")} for e in audit if is_refusal(e)]
        sample["new_job_finished"] = [
            {"status": e.get("status"), "job_kind": e.get("job_kind")}
            for e in audit
            if e.get("event") == "job_finished"
        ]
        try:
            sample["engine"] = status_summary(self.api.concurrency_status())
        except Exception as exc:  # noqa: BLE001
            self._error("concurrency_status", exc)
            sample["engine"] = None
        return sample

    def _poll_finished(self, now: float) -> list:
        if not self.finished_cursor:
            return []
        since_epoch = parse_ts(self.finished_cursor)
        since = self.finished_cursor
        try:
            rows = self.psql.query(queries.finished_jobs(self.scan_ids, self.assessment_ids, since))
        except Exception as exc:  # noqa: BLE001
            self._error("finished_jobs", exc)
            return []
        fresh = []
        newest = since_epoch
        newest_text = since
        for row in rows:
            key = (row["job_table"], int(row["id"]), row["status"])
            finished = parse_ts(row.get("finished_at"))
            if finished is not None and (newest is None or finished > newest):
                newest, newest_text = finished, row["finished_at"]
            if key in self.finished_seen:
                continue
            self.finished_seen.add(key)
            row = dict(row, observed_at=now)
            self.finished.append(row)
            self.emit_event({"type": "job_finished", **row})
            fresh.append(row)
        # Keep a small overlap so rows committed slightly out of order are not missed.
        if newest is not None and since_epoch is not None and newest - FINISHED_OVERLAP_SECONDS > since_epoch:
            from datetime import datetime, timezone

            self.finished_cursor = datetime.fromtimestamp(
                newest - FINISHED_OVERLAP_SECONDS, tz=timezone.utc
            ).isoformat()
        elif newest_text and since_epoch is None:
            self.finished_cursor = newest_text
        return fresh

    def _poll_audit(self, now: float) -> list:
        try:
            rows = self.psql.query(queries.audit_events(self.scan_ids, self.assessment_ids, self.audit_cursor))
        except Exception as exc:  # noqa: BLE001
            self._error("audit_events", exc)
            return []
        for row in rows:
            self.audit_cursor = max(self.audit_cursor, int(row["id"]))
            row["observed_at"] = now
            self.audit.append(row)
            if is_throttle(row) or is_refusal(row) or row.get("event") == "job_finished":
                self.emit_event({"type": "audit", **row})
        return rows
