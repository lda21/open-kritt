"""Security assessment state machine.

Stages run in order: collect, tool_normalize, dedupe, validation, ranking,
applicability, requirements, surface, report, then the assessment is
completed. Every unit of work is a row in ``workflows.assessment_jobs``:

* planning a stage (under the assessment row lock) inserts a ``__plan__`` row
  plus one job per target, honouring the stage toggles and the job limit;
* jobs are claimed one at a time (``FOR UPDATE SKIP LOCKED``), executed without
  holding any lock and completed in their own transaction, so a completed job
  is never rerun and an interrupted engine resumes where it stopped;
* when a stage has no open job left it is finalized (under the lock) and the
  next stage starts.

A stopped assessment is noticed between jobs. Unrecoverable problems (member
scans missing, systemic model configuration errors, deterministic stage
errors) fail the assessment with a sanitized error. Model jobs follow the
post-processing retry policy: validation errors are retried with bounded
feedback, provider refusals are never retried beyond
``ENGINE_CYBER_SAFETY_RETRY_COUNT``, rate limits defer the job.
"""

from __future__ import annotations

import hashlib
import inspect
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

try:
    from ..account_activity import AccountInactiveError
except ImportError:  # deploy backport: engines without per-account active switches never raise it

    class AccountInactiveError(RuntimeError):
        pass


from ..adaptive_concurrency import report_throttle
from ..claude_auth import ClaudeCredentialRateLimited
from ..db import QUOTA_RETRY_MAX_SECONDS, RATE_LIMIT_RETRY_MAX_SECONDS, rate_limit_retry_delay
from ..harnesses import (
    CAPACITY_RATE_LIMIT_FAILURES,
    CATALOG_PENDING_FAILURES,
    RETRYABLE_RATE_LIMIT_FAILURES,
    HarnessError,
    harness_failure_retry_count,
    normalize_harness_name,
)
from ..job_audit import JobAuditTrail
from ..model_output_artifacts import record_model_error_output
from ..models import ModelSelection, with_access_program
from ..prompting import append_schema_prompt
from ..runtime_config import runtime_int
from ..schema import OutputValidationError
from ..workspace import (
    cleanup_job_workspace,
    cleanup_workspace,
    image_workspace_enabled,
    mark_provider_account_available,
    mark_provider_account_rate_limited,
    prepare_dependency_workspace,
    provider_account_lease,
    workspace_prompt_context,
)
from .catalog import AsvsCatalog, known_cwes, load_catalog
from .completeness import (
    assessment_completeness,
    excluded_scan_completeness,
    launch_exclusions,
    scan_completeness,
)
from .dedupe import (
    CONFIDENCE_ORDER,
    build_dedupe_prompt,
    build_global_clusters,
    candidate_blocks,
    dedupe_schema,
    exact_groups,
    exact_representatives,
    finding_fingerprint,
    known_component_names,
    record_components,
    validate_dedupe_output,
)
from .evidence import EvidenceRoot, mask_secret_like_tokens
from .normalize import bounded_text, is_collectable, normalize_scan_finding
from .ranking import (
    RANKING_BATCH_SIZE,
    build_ranking_prompt,
    check_ranking_output,
    next_ranking_batch,
    ranking_batches_needed,
    ranking_schema,
)
from .report import build_report, render_markdown
from .requirements import (
    applicability_schema,
    build_applicability_prompt,
    build_requirements_prompt,
    check_applicability_output,
    check_requirements_output,
    consolidate_requirements,
    findings_by_requirement,
    requirements_schema,
    sections_to_assess,
)
from .schemas import AssessmentOutputError
from .severity import (
    build_evidence_ranking_prompt,
    check_evidence_ranking_output,
    evidence_ranking_schema,
    is_evidence_scoring,
)
from .surface import build_surface, inventory_statistics, iter_strings, mentioned_paths
from .tool_imports import ToolImportError, load_raw_json, parse_tool_output
from .validation import (
    MAX_COMPONENT_GROUP,
    attacker_model_text,
    build_group_validation_prompt,
    build_validation_prompt,
    check_group_validation_output,
    check_validation_output,
    component_group_key,
    operator_context_text,
    validation_group_schema,
    validation_schema,
)

LOGGER = logging.getLogger("open_kritt_engine.assessments")

STAGES = (
    "collect",
    "tool_normalize",
    "dedupe",
    "validation",
    "ranking",
    "applicability",
    "requirements",
    "surface",
    "report",
)
COMPLETED_STAGE = "completed"
MODEL_STAGES = ("dedupe", "validation", "ranking", "applicability", "requirements")
SERIAL_STAGES = frozenset({"ranking"})
# Stages whose model output carries evidence the engine must verify.
EVIDENCE_STAGES = frozenset({"validation", "ranking", "applicability", "requirements"})
STAGE_TOGGLES = {
    "dedupe": "dedupe",
    "validation": "validation",
    "ranking": "ranking",
    "applicability": "requirements",
    "requirements": "requirements",
}
TOGGLE_NAMES = ("dedupe", "validation", "ranking", "requirements")
PLAN_KEY = "__plan__"
ASSESSMENT_WORKSPACE_ID_OFFSET = 1_500_000_000
EVIDENCE_WORKSPACE_ID_OFFSET = 1_900_000_000
DEFAULT_JOB_LIMIT = 300
MAX_JOB_LIMIT = 5000
MAX_DEPLOYMENT_CONTEXT_CHARS = 20_000
MAX_ATTACKER_MODEL_CHARS = 4_000
# Deferrals of one job before it fails. With the quota backoff capped at 30
# minutes this covers a weekly subscription window (about 8 days).
MAX_RATE_LIMIT_DEFERRALS = 400
MIN_RATE_LIMIT_DELAY_SECONDS = 60.0
# Limits on the whole provider account: every pending model job of the
# assessment waits, instead of each job starting and being limited in turn.
ACCOUNT_RATE_LIMIT_FAILURES = frozenset({"rate_limited", "account_quota_limited"})
QUOTA_RATE_LIMIT_FAILURES = frozenset({"account_quota_limited", "subagent_limited"})
# Stored in a blocked job's error. Resuming the stopped assessment keeps such a
# job failed (the API does not reset it), so a blocked request is never resent.
CYBER_SAFETY_BLOCK_MARKER = "Diagnostic: cyber_safety_blocked"
MAX_ERROR_CHARS = 2000
# Harness failures that no other job of this assessment could avoid: fail the assessment.
SYSTEMIC_HARNESS_FAILURES = frozenset(
    {
        "access_program_unavailable",
        "access_program_unverified",
        "auth_failed",
        "configuration_error",
        "invalid_output_schema",
        "model_access_denied",
        "model_unavailable",
        "quota_exceeded",
        "start_failed",
    }
)


class AssessmentFailure(Exception):
    """Unrecoverable assessment error; the message is stored, so it must already be sanitized."""


class _JobRateLimited(Exception):
    def __init__(self, message: str, *, retry_after_seconds: float, provider, account_home, limit_kind: str):
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds
        self.provider = provider
        self.account_home = account_home
        self.limit_kind = limit_kind


class _JobFailed(Exception):
    pass


class _JobBlocked(_JobFailed):
    """The provider blocked the job under its cyber-safety policy and no retry is allowed."""


@dataclass
class ModelJobSpec:
    prompt: str
    schema: dict[str, Any]
    check: Callable[[Any, bool], dict[str, Any]]
    apply: Callable[[Any, dict[str, Any]], None]
    on_failure: Callable[[Any, str], None] | None = None


@dataclass
class ModelJobOutcome:
    output: dict[str, Any]
    usage: dict[str, Any] | None
    attempts: int
    run_time_ms: int
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def sanitize_error(value: Any, limit: int = MAX_ERROR_CHARS) -> str:
    return bounded_text(mask_secret_like_tokens(str(value or "")), limit)


def assessment_configuration(assessment: dict[str, Any]) -> dict[str, Any]:
    """Normalized assessment configuration: stage toggles (default on), job limit, ranker id, deployment context."""

    raw = assessment.get("configuration") if isinstance(assessment.get("configuration"), dict) else {}
    stages_raw = raw.get("stages") if isinstance(raw.get("stages"), dict) else {}
    stages = {name: stages_raw.get(name) is not False for name in TOGGLE_NAMES}
    try:
        job_limit = int(raw.get("job_limit", DEFAULT_JOB_LIMIT))
    except (TypeError, ValueError):
        job_limit = DEFAULT_JOB_LIMIT
    ranker_id = raw.get("severity_ranker_id")
    try:
        ranker_id = int(ranker_id) if ranker_id is not None else None
    except (TypeError, ValueError):
        ranker_id = None
    return {
        "stages": stages,
        "job_limit": max(0, min(MAX_JOB_LIMIT, job_limit)),
        "severity_ranker_id": ranker_id,
        "deployment_context": bounded_text(raw.get("deployment_context"), MAX_DEPLOYMENT_CONTEXT_CHARS),
        "attacker_model": bounded_text(raw.get("attacker_model"), MAX_ATTACKER_MODEL_CHARS),
    }


def assessment_selection(assessment: dict[str, Any]) -> ModelSelection:
    """The assessment's model, including its Codex access program.

    The program is read from the assessment configuration with the same rules
    as a scan's, so a Codex assessment runs under the program it was created
    with and an unknown stored value fails closed in the harness.
    """

    selection = ModelSelection(
        model=str(assessment.get("model") or ""),
        model_provider=str(assessment.get("model_provider") or ""),
        harness=str(assessment.get("harness") or ""),
        thinking_effort=str(assessment.get("thinking_effort") or ""),
    )
    return with_access_program(assessment, selection)


def assessment_rate_limit_delay(deferrals: int, retry_after_seconds: float | None, limit_kind: str) -> float:
    """Backoff before a rate-limited assessment job is retried.

    The same exponential schedule as rate-limited scans: from one minute,
    doubling with each deferral of the job, up to 10 minutes for rate limits or
    30 minutes for quota and subagent limits. A provider ``retry-after`` within
    that maximum is honoured; a longer quota window is probed every 30 minutes,
    because a window can be reset before its advertised deadline.
    """

    maximum = QUOTA_RETRY_MAX_SECONDS if limit_kind in QUOTA_RATE_LIMIT_FAILURES else RATE_LIMIT_RETRY_MAX_SECONDS
    delay = rate_limit_retry_delay(max(1, int(deferrals)), float(retry_after_seconds or 0.0), maximum_seconds=maximum)
    return max(MIN_RATE_LIMIT_DELAY_SECONDS, delay)


def primary_member_scan(scans: list[dict[str, Any]]) -> dict[str, Any]:
    """The member scan whose workspace is used: most dependencies, then the lowest id."""

    def dependency_count(scan: dict[str, Any]) -> int:
        detail = scan.get("dependencies_detail")
        if isinstance(detail, list):
            return len(detail)
        return len(scan.get("dependencies") or [])

    return sorted(scans, key=lambda scan: (-dependency_count(scan), int(scan["id"])))[0]


def target_context(assessment: dict[str, Any]) -> str:
    return (
        f"Repository: {assessment.get('repo_full')}\n"
        f"Revision: {assessment.get('commit_sha') or 'HEAD'}\n"
        f"Verification standard: OWASP ASVS 5.0.0, level {int(assessment.get('asvs_level') or 2)}"
    )


def tool_run_summaries(tool_runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for run in tool_runs:
        summary = run.get("summary") if isinstance(run.get("summary"), dict) else {}
        out.append(
            {
                "tool": run.get("tool_name"),
                "version": run.get("tool_version"),
                "category": run.get("category"),
                "format": run.get("input_format"),
                "status": run.get("status"),
                "finding_count": run.get("finding_count"),
                "summary": {key: summary.get(key) for key in sorted(summary) if not isinstance(summary.get(key), list)},
            }
        )
    return out


def validation_priority(record: dict[str, Any], member_counts: dict[int, int]) -> tuple[int, int, int]:
    finding = record.get("finding") if isinstance(record.get("finding"), dict) else {}
    return (
        CONFIDENCE_ORDER.get(str(finding.get("confidence")), 3),
        -member_counts.get(int(record["id"]), 1),
        int(record["id"]),
    )


def validation_units(
    canonical: list[dict[str, Any]], member_counts: dict[int, int], *, group_size: int = MAX_COMPONENT_GROUP
) -> list[list[dict[str, Any]]]:
    """Validation jobs in priority order: tool advisories for one component in one manifest share a job."""

    units: list[list[dict[str, Any]]] = []
    open_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for record in sorted(canonical, key=lambda item: validation_priority(item, member_counts)):
        key = component_group_key(record)
        if key is None:
            units.append([record])
            continue
        unit = open_groups.get(key)
        if unit is None or len(unit) >= max(1, group_size):
            unit = []
            open_groups[key] = unit
            units.append(unit)
        unit.append(record)
    return units


def validation_job_row(unit: list[dict[str, Any]]) -> dict[str, Any]:
    ids = sorted(int(record["id"]) for record in unit)
    if len(ids) == 1:
        return {"target_key": f"finding-{ids[0]}", "kind": "model", "target": {"finding_id": ids[0]}}
    digest = hashlib.sha256(",".join(str(item) for item in ids).encode()).hexdigest()[:16]
    return {"target_key": f"component-{digest}", "kind": "model", "target": {"finding_ids": ids}}


def stage_reserve(stage: str, *, toggles: dict[str, bool], section_count: int, canonical_count: int) -> int:
    """Model jobs kept back for later stages when planning ``stage`` (documented budget policy)."""

    later = STAGES[STAGES.index(stage) + 1 :]
    reserve = 0
    if toggles.get("requirements"):
        if "applicability" in later:
            reserve += 1
        if "requirements" in later:
            reserve += section_count
    if toggles.get("ranking") and "ranking" in later:
        # One ranking job per RANKING_BATCH_SIZE findings, as ranking_batches_needed() plans them.
        batches = (canonical_count + RANKING_BATCH_SIZE - 1) // RANKING_BATCH_SIZE
        reserve += 1 if stage == "dedupe" else max(1, batches)
    return reserve


def _block_key(ids: list[int]) -> str:
    digest = hashlib.sha256(",".join(str(item) for item in sorted(ids)).encode()).hexdigest()[:16]
    return f"block-{digest}"


def _fingerprinted(record: dict[str, Any]) -> dict[str, Any]:
    return {**record, "fingerprint": finding_fingerprint(record)}


# ---------------------------------------------------------------------------
# Processor
# ---------------------------------------------------------------------------


def _lease_kwargs(data_dir, prepared) -> dict:
    """deploy backport: older engines' provider_account_lease() takes no ``env`` argument."""
    kwargs = {"data_dir": data_dir or None}
    if "env" in inspect.signature(provider_account_lease).parameters:
        kwargs["env"] = prepared.workspace.env
    return kwargs


class AssessmentProcessor:
    def __init__(
        self,
        *,
        store,
        config,
        catalog: AsvsCatalog | None = None,
        prepare_workspace: Callable[..., Any] = prepare_dependency_workspace,
        engine_started_at: datetime | None = None,
        clock: Callable[[], datetime] | None = None,
        audit_enabled: bool = True,
    ):
        self.store = store
        self.config = config
        self.catalog = catalog or load_catalog()
        self.prepare_workspace = prepare_workspace
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.engine_started_at = engine_started_at or self.clock()
        self.audit_enabled = audit_enabled
        self._evidence_roots: dict[int, EvidenceRoot] = {}
        self._evidence_lock = threading.Lock()

    # -- runtime settings -------------------------------------------------------

    @property
    def data_dir(self) -> str:
        return str(getattr(self.config, "data_dir", "") or "")

    def retry_count(self) -> int:
        return runtime_int("ENGINE_RETRY_COUNT", 2, data_dir=self.data_dir or None, minimum=0, maximum=10)

    def cyber_safety_retry_count(self) -> int:
        return runtime_int("ENGINE_CYBER_SAFETY_RETRY_COUNT", 0, data_dir=self.data_dir or None, minimum=0, maximum=10)

    def known_cwe_ids(self) -> frozenset[str]:
        return known_cwes(self.catalog)

    # -- entry point ------------------------------------------------------------

    def process_once(self, assessment: dict[str, Any], harness_for_selection: Callable[[ModelSelection], Any]) -> bool:
        """Advance one assessment by at most one unit of work. Returns ``True`` when work was done."""

        assessment_id = int(assessment["id"])
        post_commit: list[Callable[[], None]] = []
        with self.store.connect() as conn:
            current = self.store.lock_assessment(conn, assessment_id)
            if current is None or current["status"] not in ("pending", "running"):
                conn.commit()
                return False
            if current["status"] == "pending":
                self.store.mark_running(conn, assessment_id)
                current = {**current, "status": "running"}
            self.store.requeue_orphaned_jobs(conn, assessment_id, started_before=self.engine_started_at)
            stage = current.get("stage") or STAGES[0]
            if stage == COMPLETED_STAGE:
                self.store.complete_assessment(conn, assessment_id)
                conn.commit()
                return True
            try:
                if not self.store.plan_exists(conn, assessment_id, stage):
                    specs = self._plan_stage(conn, current, stage)
                    self.store.insert_jobs(conn, assessment_id, stage, specs)
                    self.store.touch(conn, assessment_id)
                    conn.commit()
                    return True
                job = self.store.claim_job(conn, assessment_id, stage, now=self.clock(), serial=stage in SERIAL_STAGES)
                if job is None:
                    if self.store.count_open_jobs(conn, assessment_id, stage):
                        conn.commit()
                        return False
                    next_stage = self._finalize_stage(conn, current, stage, post_commit)
                    self.store.set_stage(conn, assessment_id, next_stage)
                    if next_stage == COMPLETED_STAGE:
                        self.store.complete_assessment(conn, assessment_id)
                        post_commit.append(lambda: self._release_evidence(assessment_id))
                    conn.commit()
                    for action in post_commit:
                        action()
                    return True
            except AssessmentFailure as exc:
                self._fail(conn, assessment_id, str(exc))
                conn.commit()
                self._release_evidence(assessment_id)
                return True
            conn.commit()

        try:
            self._execute_job(current, job, harness_for_selection)
        except AssessmentFailure as exc:
            with self.store.connect() as conn:
                self.store.update_job(
                    conn, int(job["id"]), status="failed", error=sanitize_error(exc), finished_at=self.clock()
                )
                self._fail(conn, assessment_id, str(exc))
                conn.commit()
            self._release_evidence(assessment_id)
        except _JobRateLimited as exc:
            self._defer_job(job, exc)
        except Exception as exc:  # noqa: BLE001 - one job must never take down the worker
            LOGGER.exception("assessment %s job %s (%s) failed", assessment_id, job["id"], stage)
            message = sanitize_error(f"{stage} job failed: {type(exc).__name__}: {exc}")
            with self.store.connect() as conn:
                self.store.update_job(conn, int(job["id"]), status="failed", error=message, finished_at=self.clock())
                if job.get("kind") == "deterministic":
                    self._fail(conn, assessment_id, message)
                conn.commit()
            if job.get("kind") == "deterministic":
                self._release_evidence(assessment_id)
        return True

    def _fail(self, conn, assessment_id: int, error: str) -> None:
        LOGGER.warning("security assessment %s failed: %s", assessment_id, error)
        self.store.fail_assessment(conn, assessment_id, sanitize_error(error))

    def _defer_job(self, job: dict[str, Any], exc: _JobRateLimited) -> None:
        catalog_pending = exc.limit_kind in CATALOG_PENDING_FAILURES
        if not catalog_pending:
            report_throttle(exc.limit_kind, source="assessment")  # adaptive concurrency hook
        if exc.limit_kind not in CAPACITY_RATE_LIMIT_FAILURES:
            mark_provider_account_rate_limited(exc.provider, exc.account_home)
        deferrals = int(job.get("rate_limit_deferrals") or 0) + 1
        delay = assessment_rate_limit_delay(deferrals, exc.retry_after_seconds, exc.limit_kind)
        available_at = self.clock() + timedelta(seconds=delay)
        with self.store.connect() as conn:
            if deferrals > MAX_RATE_LIMIT_DEFERRALS:
                self.store.update_job(
                    conn,
                    int(job["id"]),
                    status="failed",
                    error=sanitize_error(f"rate limited {deferrals - 1} times; giving up: {exc}"),
                    rate_limit_deferrals=deferrals,
                    finished_at=self.clock(),
                )
            else:
                self.store.update_job(
                    conn,
                    int(job["id"]),
                    status="pending",
                    error=sanitize_error(
                        f"waiting for the model catalog; retry scheduled: {exc}"
                        if catalog_pending
                        else f"rate limited; retry scheduled: {exc}"
                    ),
                    rate_limit_deferrals=deferrals,
                    available_at=available_at,
                )
            paused = 0
            if exc.limit_kind in ACCOUNT_RATE_LIMIT_FAILURES or catalog_pending:
                # The limit is on the account (or the catalog every job of this
                # assessment depends on is unreadable), so the other pending model
                # jobs would only be deferred in turn. They wait too, without
                # counting a deferral of their own.
                paused = self.store.delay_pending_model_jobs(
                    conn, int(job["assessment_id"]), until=available_at, exclude_job_id=int(job["id"])
                )
            conn.commit()
        LOGGER.warning(
            "assessment job %s was rate limited (%s); deferred %.0fs, %s other pending jobs wait as well",
            job["id"],
            exc.limit_kind,
            delay,
            paused,
        )

    # -- planning ---------------------------------------------------------------

    def _plan_row(self, **output: Any) -> dict[str, Any]:
        return {"target_key": PLAN_KEY, "kind": "plan", "status": "completed", "output_json": output}

    def _budget(self, conn, assessment: dict[str, Any], stage: str, *, canonical_count: int) -> tuple[int, int]:
        config = assessment_configuration(assessment)
        used = self.store.count_model_jobs(conn, int(assessment["id"]))
        remaining = max(0, config["job_limit"] - used)
        reserve = stage_reserve(
            stage,
            toggles=config["stages"],
            section_count=len(self.catalog.sections(int(assessment.get("asvs_level") or 2))),
            canonical_count=canonical_count,
        )
        return max(0, remaining - reserve), remaining

    def _plan_stage(self, conn, assessment: dict[str, Any], stage: str) -> list[dict[str, Any]]:
        config = assessment_configuration(assessment)
        assessment_id = int(assessment["id"])
        toggle = STAGE_TOGGLES.get(stage)
        if toggle is not None and not config["stages"].get(toggle, True):
            return [self._plan_row(planned=0, disabled=True, note=f"{toggle} stage disabled by configuration")]

        if stage == "collect":
            return [self._plan_row(planned=1), {"target_key": "collect", "kind": "deterministic"}]
        if stage == "tool_normalize":
            pending = [run for run in self.store.load_tool_runs(conn, assessment_id) if run["status"] == "pending"]
            if not pending:
                return [self._plan_row(planned=0, note="no tool runs to normalize")]
            return [self._plan_row(planned=1), {"target_key": "normalize", "kind": "deterministic"}]
        if stage in ("surface", "report"):
            return [self._plan_row(planned=1), {"target_key": stage, "kind": "deterministic"}]

        findings = self.store.load_findings(conn, assessment_id)
        canonical = [record for record in findings if record.get("is_canonical") is not False]
        budget, remaining = self._budget(conn, assessment, stage, canonical_count=len(canonical))

        if stage == "dedupe":
            representatives, _groups = exact_representatives(findings)
            blocks = candidate_blocks(representatives, component_names=known_component_names(findings))
            planned = blocks[:budget]
            skipped = blocks[budget:]
            specs = [
                {"target_key": _block_key(block), "kind": "model", "target": {"finding_ids": sorted(block)}}
                for block in planned
            ]
            return [
                self._plan_row(
                    planned=len(specs),
                    skipped=len(skipped),
                    skipped_reason="job_limit" if skipped else None,
                    budget=budget,
                    remaining=remaining,
                ),
                *specs,
            ]
        if stage == "validation":
            member_counts: dict[int, int] = {}
            for record in findings:
                canonical_id = record.get("canonical_id")
                if canonical_id is not None:
                    member_counts[int(canonical_id)] = member_counts.get(int(canonical_id), 0) + 1
            units = validation_units(canonical, member_counts)
            planned = units[:budget]
            skipped = [record for unit in units[budget:] for record in unit]
            specs = [validation_job_row(unit) for unit in planned]
            return [
                self._plan_row(
                    planned=len(specs),
                    planned_findings=sum(len(unit) for unit in planned),
                    skipped=len(skipped),
                    skipped_finding_ids=[int(record["id"]) for record in skipped],
                    skipped_reason="job_limit" if skipped else None,
                    budget=budget,
                    remaining=remaining,
                ),
                *specs,
            ]
        if stage == "ranking":
            needed = ranking_batches_needed(findings)
            planned_count = min(needed, budget)
            specs = [
                {"target_key": f"batch-{index:04d}", "kind": "model", "target": {"batch": index}}
                for index in range(1, planned_count + 1)
            ]
            return [
                self._plan_row(
                    planned=planned_count,
                    skipped=needed - planned_count,
                    skipped_reason="job_limit" if needed > planned_count else None,
                    budget=budget,
                    remaining=remaining,
                ),
                *specs,
            ]
        if stage == "applicability":
            if budget < 1:
                return [self._plan_row(planned=0, skipped=1, skipped_reason="job_limit", budget=budget)]
            level = int(assessment.get("asvs_level") or 2)
            section_ids = [section["section_id"] for section in self.catalog.sections(level)]
            return [
                self._plan_row(planned=1, budget=budget, remaining=remaining),
                {"target_key": "sections", "kind": "model", "target": {"section_ids": section_ids}},
            ]
        if stage == "requirements":
            level = int(assessment.get("asvs_level") or 2)
            decisions = self._applicability_decisions(conn, assessment_id)
            sections = sections_to_assess(self.catalog, level, decisions)
            planned = sections[:budget]
            skipped = sections[budget:]
            specs = [
                {
                    "target_key": f"section-{section['section_id']}",
                    "kind": "model",
                    "target": {"section_id": section["section_id"]},
                }
                for section in planned
            ]
            return [
                self._plan_row(
                    planned=len(specs),
                    skipped=len(skipped),
                    skipped_section_ids=[section["section_id"] for section in skipped],
                    skipped_reason="job_limit" if skipped else None,
                    budget=budget,
                    remaining=remaining,
                ),
                *specs,
            ]
        raise AssessmentFailure(f"unknown assessment stage {stage!r}")

    def _applicability_decisions(self, conn, assessment_id: int) -> dict[str, dict[str, Any]] | None:
        for job in self.store.load_jobs(conn, assessment_id, "applicability"):
            if job.get("kind") == "model" and job["status"] == "completed" and isinstance(job.get("output_json"), dict):
                sections = job["output_json"].get("sections")
                return sections if isinstance(sections, dict) else None
        return None

    def _technology_profile(self, conn, assessment_id: int) -> dict[str, Any] | None:
        for job in self.store.load_jobs(conn, assessment_id, "applicability"):
            if job.get("kind") == "model" and job["status"] == "completed" and isinstance(job.get("output_json"), dict):
                return job["output_json"].get("technology_profile")
        return None

    # -- finalization -------------------------------------------------------------

    def _finalize_stage(self, conn, assessment: dict[str, Any], stage: str, post_commit: list) -> str:
        assessment_id = int(assessment["id"])
        if stage == "dedupe":
            findings = self.store.load_findings(conn, assessment_id)
            confirmed: list[dict[str, Any]] = []
            gap_groups: list[dict[str, Any]] = []
            related: list[dict[str, Any]] = []
            for job in self.store.load_jobs(conn, assessment_id, "dedupe"):
                if job.get("kind") == "model" and job["status"] == "completed":
                    output = job.get("output_json") or {}
                    confirmed.extend(output.get("clusters") or [])
                    gap_groups.extend(output.get("control_gap_groups") or [])
                    related.extend(output.get("related") or [])
            clusters = build_global_clusters(
                findings,
                exact=exact_groups(findings),
                confirmed=confirmed,
                cluster_prefix=f"assessment-{assessment_id}",
                control_gap_groups=gap_groups,
                related=related,
            )
            for finding_id, fields in clusters.items():
                self.store.update_finding(
                    conn,
                    finding_id,
                    cluster_id=fields["cluster_id"],
                    canonical_id=fields["canonical_id"],
                    is_canonical=fields["is_canonical"],
                    dedupe_method=fields["dedupe_method"],
                    dedupe_reason=fields["dedupe_reason"],
                    dedupe_details=fields["dedupe_details"],
                )
        elif stage == "requirements":
            self._consolidate(conn, assessment)
        index = STAGES.index(stage)
        return STAGES[index + 1] if index + 1 < len(STAGES) else COMPLETED_STAGE

    def _consolidate(self, conn, assessment: dict[str, Any]) -> None:
        assessment_id = int(assessment["id"])
        level = int(assessment.get("asvs_level") or 2)
        config = assessment_configuration(assessment)
        findings = self.store.load_findings(conn, assessment_id)
        decisions = self._applicability_decisions(conn, assessment_id) or {}
        model_results: dict[str, dict[str, Any]] = {}
        reasons: dict[str, str] = {}
        evidence_available = True
        all_jobs = self.store.load_jobs(conn, assessment_id)
        for job in all_jobs:
            output = job.get("output_json") if isinstance(job.get("output_json"), dict) else {}
            if (
                job.get("kind") == "model"
                and job["status"] == "completed"
                and output.get("evidence_available") is False
            ):
                evidence_available = False
            if job["stage"] != "requirements":
                continue
            if job.get("kind") == "plan":
                for section_id in output.get("skipped_section_ids") or []:
                    reasons[str(section_id)] = "job limit reached before this section was assessed"
                continue
            section_id = str((job.get("target") or {}).get("section_id"))
            if job["status"] == "completed":
                model_results.update(output.get("requirements") or {})
            elif job["status"] == "failed":
                reasons[section_id] = "the requirements job for this section failed"
            elif job["status"] == "skipped":
                reasons[section_id] = "the requirements job for this section was skipped"
        if not config["stages"]["requirements"]:
            reasons = {section["section_id"]: "requirements stage disabled" for section in self.catalog.sections(level)}
        for section in self.catalog.sections(level):
            reasons.setdefault(section["section_id"], "no requirements job was run for this section")
        rows = consolidate_requirements(
            self.catalog,
            level=level,
            section_decisions=decisions,
            model_results=model_results,
            findings=findings,
            not_assessed_reasons=reasons,
            evidence_available=evidence_available,
        )
        self.store.replace_requirements(conn, assessment_id, rows)

    # -- job execution ------------------------------------------------------------

    def _execute_job(self, assessment: dict[str, Any], job: dict[str, Any], harness_for_selection) -> None:
        stage = job["stage"]
        if job.get("kind") == "deterministic":
            handler = {
                "collect": self._run_collect,
                "tool_normalize": self._run_tool_normalize,
                "surface": self._run_surface,
                "report": self._run_report,
            }.get(stage)
            if handler is None:
                raise AssessmentFailure(f"no deterministic handler for stage {stage}")
            handler(assessment, job)
            return
        with self.store.connect() as conn:
            scans = self.store.load_member_scans(conn, list(assessment.get("scan_ids") or []))
        if not scans:
            raise AssessmentFailure("member scans no longer exist")
        builder = {
            "dedupe": self._dedupe_spec,
            "validation": self._validation_spec,
            "ranking": self._ranking_spec,
            "applicability": self._applicability_spec,
            "requirements": self._requirements_spec,
        }.get(stage)
        if builder is None:
            raise AssessmentFailure(f"no model handler for stage {stage}")
        evidence_root = self.evidence_root(assessment, scans) if stage in EVIDENCE_STAGES else EvidenceRoot(None)
        spec: ModelJobSpec | None = None
        try:
            spec = builder(assessment, job, evidence_root)
            if spec is None:
                with self.store.connect() as conn:
                    self.store.update_job(
                        conn, int(job["id"]), status="skipped", error="nothing to do", finished_at=self.clock()
                    )
                    conn.commit()
                return
            outcome = self._run_model_job(assessment, job, spec, harness_for_selection, primary_member_scan(scans))
        except _JobBlocked as exc:
            # Record the job as failed, exactly as an ordinary failure, then stop
            # the assessment. A resume continues with this job left failed.
            message = sanitize_error(exc)
            with self.store.connect() as conn:
                if spec is not None and spec.on_failure is not None:
                    spec.on_failure(conn, message)
                self.store.update_job(conn, int(job["id"]), status="failed", error=message, finished_at=self.clock())
                conn.commit()
            raise AssessmentFailure(message) from exc
        except _JobFailed as exc:
            message = sanitize_error(exc)
            with self.store.connect() as conn:
                if spec is not None and spec.on_failure is not None:
                    spec.on_failure(conn, message)
                self.store.update_job(conn, int(job["id"]), status="failed", error=message, finished_at=self.clock())
                conn.commit()
            return
        output = dict(outcome.output)
        if stage in EVIDENCE_STAGES:
            output["evidence_available"] = evidence_root.available
        with self.store.connect() as conn:
            spec.apply(conn, output)
            self.store.update_job(
                conn,
                int(job["id"]),
                status="completed",
                output_json=output,
                raw_token_usage=outcome.usage,
                run_time_ms=outcome.run_time_ms,
                attempts=int(job.get("attempts") or 0) + outcome.attempts,
                error=" | ".join(outcome.errors)[:MAX_ERROR_CHARS] or None,
                finished_at=self.clock(),
            )
            conn.commit()

    # -- evidence workspace ---------------------------------------------------------

    def evidence_root(self, assessment: dict[str, Any], scans: list[dict[str, Any]]) -> EvidenceRoot:
        """Engine-side pristine copy of the primary member scan's workspace (never given to a runner)."""

        assessment_id = int(assessment["id"])
        with self._evidence_lock:
            cached = self._evidence_roots.get(assessment_id)
            if cached is not None and cached.available:
                return cached
            workspace_id = EVIDENCE_WORKSPACE_ID_OFFSET + assessment_id
            try:
                cleanup_job_workspace(self.data_dir, workspace_id)
                prepared = self.prepare_workspace(
                    data_dir=self.data_dir,
                    checkout_cache_dir=getattr(self.config, "checkout_cache_dir", None),
                    metadata_id=workspace_id,
                    scan=primary_member_scan(scans),
                    github_token=getattr(self.config, "github_token", None),
                    agent_skills=[],
                    harness_name="none",
                    model_provider=None,
                    use_snapshot_image=False,
                )
                root = EvidenceRoot(getattr(prepared, "source_repo_dir", None) or prepared.repo_dir)
            except Exception as exc:  # noqa: BLE001 - unavailable evidence fails closed downstream
                LOGGER.warning("assessment %s evidence workspace unavailable: %s", assessment_id, type(exc).__name__)
                root = EvidenceRoot(
                    None, unavailable_reason=f"evidence workspace could not be prepared ({type(exc).__name__})"
                )
            if root.available:
                self._evidence_roots[assessment_id] = root
            return root

    def _release_evidence(self, assessment_id: int) -> None:
        with self._evidence_lock:
            self._evidence_roots.pop(assessment_id, None)
        if self.data_dir:
            cleanup_job_workspace(self.data_dir, EVIDENCE_WORKSPACE_ID_OFFSET + assessment_id)

    # -- deterministic stages ---------------------------------------------------------

    def _complete_job(self, conn, job: dict[str, Any], output: dict[str, Any]) -> None:
        self.store.update_job(
            conn,
            int(job["id"]),
            status="completed",
            output_json=output,
            attempts=int(job.get("attempts") or 0) + 1,
            finished_at=self.clock(),
        )

    def _run_collect(self, assessment: dict[str, Any], job: dict[str, Any]) -> None:
        assessment_id = int(assessment["id"])
        scan_ids = [int(value) for value in assessment.get("scan_ids") or []]
        known = self.known_cwe_ids()
        with self.store.connect() as conn:
            scans = self.store.load_member_scans(conn, scan_ids)
            found = {int(scan["id"]) for scan in scans}
            missing = sorted(set(scan_ids) - found)
            if not scan_ids:
                raise AssessmentFailure("the assessment has no member scans")
            if missing:
                raise AssessmentFailure(f"member scan(s) {missing} no longer exist")
            for scan in scans:
                if scan.get("status") != "completed":
                    raise AssessmentFailure(f"member scan {scan['id']} is not completed (status {scan.get('status')})")
                if scan.get("repo_full") != assessment.get("repo_full") or (scan.get("commit_sha") or None) != (
                    assessment.get("commit_sha") or None
                ):
                    raise AssessmentFailure(f"member scan {scan['id']} targets a different repository or revision")
            records: list[dict[str, Any]] = []
            per_scan: dict[str, int] = {}
            for scan in scans:
                count = 0
                for vulnerability in self.store.load_member_vulnerabilities(conn, int(scan["id"])):
                    if not is_collectable(vulnerability):
                        continue
                    record = normalize_scan_finding(
                        vulnerability,
                        catalog=self.catalog,
                        known_cwe_ids=known,
                        workflow_name=vulnerability.get("workflow_name"),
                    )
                    records.append(_fingerprinted(record))
                    count += 1
                per_scan[str(scan["id"])] = count
            completeness = self._member_completeness(conn, scans, assessment.get("configuration"))
            self.store.delete_findings(conn, assessment_id, source_kind="scan_finding")
            self.store.insert_findings(conn, assessment_id, records)
            self._complete_job(
                conn, job, {"collected": len(records), "per_scan": per_scan, "completeness": completeness}
            )
            conn.commit()

    def _member_completeness(self, conn, scans: list[dict[str, Any]], configuration: Any = None) -> dict[str, Any]:
        """Per member scan: complete, incomplete or unknown, with the units that were not analysed.

        Scans the operator proceeded without (``configuration.launch.excluded``) are listed as
        incomplete with their whole workflow not analysed.
        """

        workflow_ids = [int(scan["workflow_id"]) for scan in scans if scan.get("workflow_id") is not None]
        names = self.store.load_workflow_names(conn, workflow_ids) if workflow_ids else {}
        rows = [
            scan_completeness(
                scan,
                workflow_name=names.get(int(scan["workflow_id"])) if scan.get("workflow_id") is not None else None,
                step_gaps=self.store.load_member_analysis_gaps(conn, int(scan["id"])),
            )
            for scan in scans
        ]
        member_ids = {int(scan["id"]) for scan in scans}
        for entry in launch_exclusions(configuration):
            row = excluded_scan_completeness(entry)
            if row is not None and row["scan_id"] not in member_ids:
                rows.append(row)
        return assessment_completeness(rows)

    def _run_tool_normalize(self, assessment: dict[str, Any], job: dict[str, Any]) -> None:
        assessment_id = int(assessment["id"])
        known = self.known_cwe_ids()
        normalized_runs = 0
        failed_runs = 0
        total = 0
        with self.store.connect() as conn:
            for run in self.store.load_tool_runs(conn, assessment_id, with_raw=True):
                if run["status"] != "pending":
                    continue
                try:
                    raw = load_raw_json(run.get("raw"))
                    parsed = parse_tool_output(
                        run["input_format"],
                        raw,
                        category=run.get("category"),
                        tool_name=run.get("tool_name"),
                        tool_version=run.get("tool_version"),
                        catalog=self.catalog,
                        known_cwe_ids=known,
                        target=run.get("target_description"),
                    )
                except Exception as exc:  # noqa: BLE001 - one bad upload must not stop the assessment
                    failed_runs += 1
                    # Only ToolImportError messages are written by the importer and never quote content;
                    # the text of any other exception may, so only its type is recorded.
                    reason = str(exc) if isinstance(exc, ToolImportError) else "the content does not match the format"
                    self.store.update_tool_run(
                        conn,
                        int(run["id"]),
                        status="failed",
                        error=sanitize_error(f"{type(exc).__name__}: {reason}", 1000),
                        finding_count=0,
                        summary={"tool": run.get("tool_name"), "input_format": run.get("input_format")},
                    )
                    continue
                records = []
                for finding in parsed.findings:
                    status = finding.pop("cwe_status", None)
                    records.append(
                        _fingerprinted(
                            {
                                "source_kind": "tool_finding",
                                "source_tool_run_id": int(run["id"]),
                                "finding": finding,
                                "cwe": finding["cwe"],
                                "cwe_status": status,
                                "asvs_requirements": list(finding.get("asvs_requirements") or []),
                                "finding_class": finding["finding_class"],
                            }
                        )
                    )
                self.store.insert_findings(conn, assessment_id, records)
                self.store.update_tool_run(
                    conn,
                    int(run["id"]),
                    status="normalized",
                    error=None,
                    finding_count=len(records),
                    summary=parsed.summary,
                )
                normalized_runs += 1
                total += len(records)
            self._complete_job(
                conn, job, {"normalized_runs": normalized_runs, "failed_runs": failed_runs, "findings": total}
            )
            conn.commit()

    def _run_surface(self, assessment: dict[str, Any], job: dict[str, Any]) -> None:
        assessment_id = int(assessment["id"])
        with self.store.connect() as conn:
            scans = self.store.load_member_scans(conn, list(assessment.get("scan_ids") or []))
        if not scans:
            raise AssessmentFailure("member scans no longer exist")
        evidence_root = self.evidence_root(assessment, scans)
        mentions: set[str] = set()
        inventory: list[dict[str, Any]] = []
        with self.store.connect() as conn:
            for scan in scans:
                answers: list[Any] = []
                for answer in self.store.iter_step_answers(conn, int(scan["id"])):
                    answers.append(answer)
                    mentions |= mentioned_paths(iter_strings(answer))
                inventory.append(inventory_statistics(int(scan["id"]), answers))
                for answer in self.store.iter_member_finding_answers(conn, int(scan["id"])):
                    mentions |= mentioned_paths(iter_strings(answer))
            for record in self.store.load_findings(conn, assessment_id):
                mentions |= mentioned_paths(iter_strings(record.get("finding")))
                mentions |= mentioned_paths(iter_strings(record.get("validation")))
            for row in self.store.load_requirements(conn, assessment_id):
                mentions |= mentioned_paths(iter_strings(row.get("evidence")))
            surface = build_surface(evidence_root=evidence_root, corpus=sorted(mentions), inventory=inventory)
            self._complete_job(conn, job, {"surface": surface})
            conn.commit()

    def _run_report(self, assessment: dict[str, Any], job: dict[str, Any]) -> None:
        assessment_id = int(assessment["id"])
        with self.store.connect() as conn:
            current = self.store.load_assessment(conn, assessment_id) or assessment
            scans = self.store.load_member_scans(conn, list(current.get("scan_ids") or []))
            tool_runs = self.store.load_tool_runs(conn, assessment_id)
            findings = self.store.load_findings(conn, assessment_id)
            requirements = self.store.load_requirements(conn, assessment_id)
            jobs = self.store.load_jobs(conn, assessment_id)
            surface = None
            completeness = None
            stage_notes: dict[str, Any] = {}
            evidence_available = True
            for item in jobs:
                output = item.get("output_json") if isinstance(item.get("output_json"), dict) else {}
                if item["stage"] == "collect" and item.get("kind") == "deterministic" and item["status"] == "completed":
                    completeness = output.get("completeness")
                if item["stage"] == "surface" and item.get("kind") == "deterministic" and item["status"] == "completed":
                    surface = output.get("surface")
                if item.get("kind") == "plan":
                    note = {
                        key: output.get(key)
                        for key in ("planned", "skipped", "skipped_reason", "disabled", "note")
                        if output.get(key) not in (None, [], "")
                    }
                    if note:
                        stage_notes[item["stage"]] = note
                if (
                    item.get("kind") == "model"
                    and item["status"] == "completed"
                    and output.get("evidence_available") is False
                ):
                    evidence_available = False
            failed = {}
            for item in jobs:
                if item.get("kind") == "model" and item["status"] == "failed":
                    failed[item["stage"]] = failed.get(item["stage"], 0) + 1
            for stage, count in failed.items():
                stage_notes.setdefault(stage, {})["failed_jobs"] = count
            member_scans = []
            for scan in scans:
                names = sorted(
                    {
                        str(record["source_workflow_name"])
                        for record in findings
                        if record.get("source_scan_id") == scan["id"] and record.get("source_workflow_name")
                    }
                )
                member_scans.append(
                    {
                        "id": int(scan["id"]),
                        "status": scan.get("status"),
                        "workflow_names": names,
                        "finding_count": sum(1 for record in findings if record.get("source_scan_id") == scan["id"]),
                    }
                )
            report = build_report(
                assessment=current,
                member_scans=member_scans,
                tool_runs=tool_runs,
                findings=findings,
                requirements=requirements,
                catalog=self.catalog,
                surface=surface,
                jobs=jobs,
                stage_notes=stage_notes,
                technology_profile=self._technology_profile(conn, assessment_id),
                evidence_available=evidence_available,
                generated_at=self.clock().isoformat(),
                completeness=completeness
                if completeness is not None
                else self._member_completeness(conn, scans, current.get("configuration")),
                scans=scans,
            )
            markdown = render_markdown(report)
            self.store.store_report(conn, assessment_id, report, markdown)
            self._complete_job(conn, job, {"report_chars": len(markdown)})
            conn.commit()

    # -- model stage specs ------------------------------------------------------------

    def _load_finding_map(self, assessment_id: int) -> dict[int, dict[str, Any]]:
        with self.store.connect() as conn:
            return {int(record["id"]): record for record in self.store.load_findings(conn, assessment_id)}

    def _dedupe_spec(self, assessment, job, evidence_root) -> ModelJobSpec | None:
        ids = [int(value) for value in (job.get("target") or {}).get("finding_ids") or []]
        findings = self._load_finding_map(int(assessment["id"]))
        records = [findings[item] for item in ids if item in findings]
        if len(records) < 2:
            return None
        record_ids = [int(record["id"]) for record in records]
        names = known_component_names(list(findings.values()))
        components = {int(record["id"]): record_components(record, names) for record in records}
        return ModelJobSpec(
            prompt=build_dedupe_prompt(target_context=target_context(assessment), records=records),
            schema=dedupe_schema(),
            check=lambda payload, final: validate_dedupe_output(
                payload, ids=record_ids, components=components, final_attempt=final
            ),
            apply=lambda conn, output: None,
        )

    def _validation_spec(self, assessment, job, evidence_root) -> ModelJobSpec | None:
        target = job.get("target") or {}
        if target.get("finding_ids"):
            return self._group_validation_spec(assessment, target, evidence_root)
        finding_id = int(target.get("finding_id") or 0)
        record = self._load_finding_map(int(assessment["id"])).get(finding_id)
        if record is None:
            return None
        known = self.known_cwe_ids()
        level = int(assessment.get("asvs_level") or 2)
        config = assessment_configuration(assessment)

        def apply(conn, output: dict[str, Any]) -> None:
            self._store_validation(conn, finding_id, output)

        def on_failure(conn, message: str) -> None:
            self.store.update_finding(conn, finding_id, validation={"status": "failed", "error": message})

        return ModelJobSpec(
            prompt=build_validation_prompt(
                target_context=target_context(assessment),
                record=record,
                catalog=self.catalog,
                asvs_level=level,
                deployment_context=config["deployment_context"],
                attacker_model=config["attacker_model"],
            ),
            schema=validation_schema(),
            check=lambda payload, final: check_validation_output(
                payload,
                record=record,
                catalog=self.catalog,
                known_cwe_ids=known,
                evidence_root=evidence_root,
                final_attempt=final,
            ),
            apply=apply,
            on_failure=on_failure,
        )

    def _store_validation(self, conn, finding_id: int, output: dict[str, Any]) -> None:
        self.store.update_finding(
            conn,
            finding_id,
            validation_verdict=output["verdict"],
            validation=output,
            cwe=output["cwe"],
            cwe_status=output["cwe_status"],
            asvs_requirements=list(output["asvs_requirements"]),
            finding_class=output["finding_class"],
        )

    def _group_validation_spec(self, assessment, target, evidence_root) -> ModelJobSpec | None:
        findings = self._load_finding_map(int(assessment["id"]))
        records = [findings[int(item)] for item in target.get("finding_ids") or [] if int(item) in findings]
        if not records:
            return None
        ids = [int(record["id"]) for record in records]
        known = self.known_cwe_ids()
        level = int(assessment.get("asvs_level") or 2)
        config = assessment_configuration(assessment)

        def apply(conn, output: dict[str, Any]) -> None:
            results = output["results"]
            for finding_id in ids:
                if str(finding_id) in results:
                    self._store_validation(conn, finding_id, results[str(finding_id)])
                else:
                    self.store.update_finding(
                        conn,
                        finding_id,
                        validation={"status": "failed", "error": "the grouped answer had no result for this finding"},
                    )

        def on_failure(conn, message: str) -> None:
            for finding_id in ids:
                self.store.update_finding(conn, finding_id, validation={"status": "failed", "error": message})

        return ModelJobSpec(
            prompt=build_group_validation_prompt(
                target_context=target_context(assessment),
                records=records,
                catalog=self.catalog,
                asvs_level=level,
                deployment_context=config["deployment_context"],
                attacker_model=config["attacker_model"],
            ),
            schema=validation_group_schema(),
            # Keys are strings so the stored job output is plain JSON.
            check=lambda payload, final: {
                "results": {
                    str(finding_id): result
                    for finding_id, result in check_group_validation_output(
                        payload,
                        records=records,
                        catalog=self.catalog,
                        known_cwe_ids=known,
                        evidence_root=evidence_root,
                        final_attempt=final,
                    ).items()
                }
            },
            apply=apply,
            on_failure=on_failure,
        )

    def _resolve_ranker(self, conn, assessment: dict[str, Any], config: dict[str, Any]) -> dict[str, Any] | None:
        """The configured ranker; else the one earlier ranking batches of this assessment used; else the default.

        Reusing the ranker of completed batches keeps one assessment on one ranker
        version even when a newer default ranker is installed meanwhile.
        """

        if config["severity_ranker_id"] is not None:
            ranker = self.store.load_severity_ranker(conn, config["severity_ranker_id"])
            if ranker is None:
                raise _JobFailed(f"severity ranker {config['severity_ranker_id']} no longer exists")
            return ranker
        for job in self.store.load_jobs(conn, int(assessment["id"]), "ranking"):
            output = job.get("output_json") if isinstance(job.get("output_json"), dict) else {}
            used = output.get("ranker") if isinstance(output.get("ranker"), dict) else {}
            if job["status"] == "completed" and used.get("id") is not None:
                ranker = self.store.load_severity_ranker(conn, int(used["id"]))
                if ranker is None:
                    raise _JobFailed(f"severity ranker {used['id']} used by earlier batches no longer exists")
                return ranker
        return self.store.load_severity_ranker(conn, None)

    def _ranking_spec(self, assessment, job, evidence_root) -> ModelJobSpec | None:
        assessment_id = int(assessment["id"])
        config = assessment_configuration(assessment)
        with self.store.connect() as conn:
            findings = self.store.load_findings(conn, assessment_id)
            ranker = self._resolve_ranker(conn, assessment, config)
        anchors, targets = next_ranking_batch(findings)
        if not targets:
            return None
        ranker_info = (
            {"id": ranker.get("id"), "name": ranker.get("name"), "scoring": ranker.get("scoring") or "definitions"}
            if ranker
            else None
        )

        def apply(conn, output: dict[str, Any]) -> None:
            for update in output["updates"]:
                fields = {"rank": update["rank"]}
                if "impact_level" in update:
                    fields["impact_level"] = update["impact_level"]
                    fields["severity"] = update["severity"]
                self.store.update_finding(conn, int(update["id"]), **fields)

        if is_evidence_scoring(ranker):
            members_by_canonical: dict[int, list[dict[str, Any]]] = {}
            for record in findings:
                if record.get("is_canonical") is False and record.get("canonical_id") is not None:
                    members_by_canonical.setdefault(int(record["canonical_id"]), []).append(record)
            context_present = bool(str(config["deployment_context"] or "").strip())
            return ModelJobSpec(
                prompt=build_evidence_ranking_prompt(
                    target_context=target_context(assessment),
                    ranker_text=str((ranker or {}).get("content") or ""),
                    anchors=anchors,
                    targets=targets,
                    members_by_canonical=members_by_canonical,
                    deployment_context=config["deployment_context"],
                    attacker_model=attacker_model_text(config["attacker_model"]),
                ),
                schema=evidence_ranking_schema(),
                check=lambda payload, final: {
                    "updates": check_evidence_ranking_output(
                        payload,
                        anchors=anchors,
                        targets=targets,
                        findings=findings,
                        ranker=ranker,
                        deployment_context_present=context_present,
                        evidence_root=evidence_root,
                        final_attempt=final,
                    ),
                    "ranker": ranker_info,
                },
                apply=apply,
            )

        return ModelJobSpec(
            prompt=build_ranking_prompt(
                target_context=target_context(assessment)
                + "\n\n"
                + operator_context_text(config["deployment_context"]),
                ranker_text=str((ranker or {}).get("content") or ""),
                anchors=anchors,
                targets=targets,
            ),
            schema=ranking_schema(),
            check=lambda payload, final: {
                "updates": check_ranking_output(payload, anchors=anchors, targets=targets, ranker=ranker_info),
                "ranker": ranker_info,
            },
            apply=apply,
        )

    def _applicability_spec(self, assessment, job, evidence_root) -> ModelJobSpec | None:
        level = int(assessment.get("asvs_level") or 2)
        config = assessment_configuration(assessment)
        sections = self.catalog.sections(level)
        section_ids = [section["section_id"] for section in sections]
        with self.store.connect() as conn:
            tool_runs = self.store.load_tool_runs(conn, int(assessment["id"]))
        return ModelJobSpec(
            prompt=build_applicability_prompt(
                target_context=target_context(assessment),
                sections=sections,
                catalog=self.catalog,
                asvs_level=level,
                deployment_context=config["deployment_context"],
                tool_summaries=tool_run_summaries(tool_runs),
            ),
            schema=applicability_schema(),
            check=lambda payload, final: check_applicability_output(
                payload, section_ids=section_ids, evidence_root=evidence_root, final_attempt=final
            ),
            apply=lambda conn, output: None,
        )

    def _requirements_spec(self, assessment, job, evidence_root) -> ModelJobSpec | None:
        assessment_id = int(assessment["id"])
        level = int(assessment.get("asvs_level") or 2)
        config = assessment_configuration(assessment)
        section_id = str((job.get("target") or {}).get("section_id") or "")
        section = next((item for item in self.catalog.sections(level) if item["section_id"] == section_id), None)
        if section is None:
            return None
        requirements = self.catalog.section_requirements(section_id, level)
        requirement_ids = [requirement.id for requirement in requirements]
        with self.store.connect() as conn:
            findings = self.store.load_findings(conn, assessment_id)
            tool_runs = self.store.load_tool_runs(conn, assessment_id)
            decisions = self._applicability_decisions(conn, assessment_id) or {}
            profile = self._technology_profile(conn, assessment_id)
        mapped = findings_by_requirement(findings, self.catalog, level)
        section_findings: dict[int, dict[str, Any]] = {}
        for requirement_id in requirement_ids:
            for record in mapped.get(requirement_id, []):
                section_findings[int(record["id"])] = record
        canonical_ids = {int(record["id"]) for record in findings if record.get("is_canonical") is not False}
        decision = decisions.get(section_id)
        applicability = (
            {"applicability": decision.get("applicability"), "rationale": decision.get("rationale")}
            if isinstance(decision, dict)
            else None
        )
        return ModelJobSpec(
            prompt=build_requirements_prompt(
                target_context=target_context(assessment),
                section=section,
                requirements=requirements,
                findings=[section_findings[key] for key in sorted(section_findings)],
                applicability=applicability,
                deployment_context=config["deployment_context"],
                tool_summaries=tool_run_summaries(tool_runs),
                technology_profile=profile,
            ),
            schema=requirements_schema(),
            check=lambda payload, final: {
                "requirements": check_requirements_output(
                    payload,
                    requirement_ids=requirement_ids,
                    finding_ids=canonical_ids,
                    evidence_root=evidence_root,
                    final_attempt=final,
                )
            },
            apply=lambda conn, output: None,
        )

    # -- model job runner -------------------------------------------------------------

    def _run_model_job(
        self,
        assessment: dict[str, Any],
        job: dict[str, Any],
        spec: ModelJobSpec,
        harness_for_selection,
        primary_scan: dict[str, Any],
    ) -> ModelJobOutcome:
        assessment_id = int(assessment["id"])
        job_id = int(job["id"])
        stage = job["stage"]
        selection = assessment_selection(assessment)
        harness_name = normalize_harness_name(selection.harness)
        workspace_id = ASSESSMENT_WORKSPACE_ID_OFFSET + job_id
        audit = JobAuditTrail(
            self.store.connect if self.audit_enabled else None,
            scan_id=None,
            assessment_id=assessment_id,
            job_kind=f"assessment_{stage}",
            job_id=job_id,
            data_dir=self.data_dir or None,
            target_key=job.get("target_key"),
        )
        audit.bind(
            model=selection.model,
            model_provider=selection.model_provider,
            harness=harness_name,
            thinking_effort=selection.thinking_effort,
            access_program=selection.access_program,
        )
        prepared = None
        finish_error: BaseException | None = None
        try:
            harness = harness_for_selection(selection)
            scan_for_workspace = {
                **primary_scan,
                "model": selection.model,
                "model_provider": selection.model_provider,
                "harness": selection.harness,
                "thinking_effort": selection.thinking_effort,
            }
            prepared = self.prepare_workspace(
                data_dir=self.data_dir,
                checkout_cache_dir=getattr(self.config, "checkout_cache_dir", None),
                metadata_id=workspace_id,
                scan=scan_for_workspace,
                github_token=getattr(self.config, "github_token", None),
                agent_skills=[],
                harness_name=harness_name,
                model_provider=selection.model_provider,
                use_snapshot_image=image_workspace_enabled(data_dir=self.data_dir or None),
            )
            final_prompt = "\n\n".join(
                part
                for part in (
                    workspace_prompt_context(prepared.layout, prepared.manifest_json),
                    append_schema_prompt(spec.prompt, spec.schema),
                )
                if part
            )
            with self.store.connect() as conn:
                self.store.update_job(
                    conn,
                    job_id,
                    prompt_filled=final_prompt,
                    prompt_sha256=hashlib.sha256(final_prompt.encode("utf-8", errors="replace")).hexdigest(),
                    model=selection.model,
                    harness=harness_name,
                )
                conn.commit()
            audit.bind(env=prepared.workspace.env)
            retry_count = self.retry_count()
            cyber_safety_retry_count = self.cyber_safety_retry_count()
            failure_counts = {"regular": 0, "cyber_safety_blocked": 0}
            attempt_errors: list[str] = []
            feedback: list[str] | None = None
            total_ms = 0
            provider = getattr(prepared.workspace, "provider_account_provider", None)
            account_home = getattr(prepared.workspace, "provider_account_home", None)
            runner_image = getattr(prepared, "runner_image", None)
            for attempt in range(1, retry_count + cyber_safety_retry_count + 2):
                started = self.clock()
                result = None
                try:
                    with provider_account_lease(provider, account_home, **_lease_kwargs(self.data_dir, prepared)):
                        attempt_prompt = audit.start_attempt(
                            attempt, prompt=final_prompt, feedback_errors=feedback, runner_image=runner_image
                        )
                        arguments = {
                            "prompt": attempt_prompt,
                            "schema": spec.schema,
                            "repo_dir": prepared.repo_dir,
                            "model": selection.model,
                            "thinking_effort": selection.thinking_effort,
                            "env": prepared.workspace.env,
                        }
                        if runner_image:
                            arguments["runner_image"] = runner_image
                        result = harness.run(**arguments)
                    mark_provider_account_available(provider, account_home)
                    final_attempt = failure_counts["regular"] >= retry_count
                    output = spec.check(result.payload, final_attempt)
                    audit.attempt_succeeded(attempt, result=result)
                    total_ms += int((self.clock() - started).total_seconds() * 1000)
                    return ModelJobOutcome(
                        output=output,
                        usage=result.usage,
                        attempts=attempt,
                        run_time_ms=total_ms,
                        errors=attempt_errors,
                    )
                except (HarnessError, OutputValidationError, ValueError) as exc:
                    total_ms += int((self.clock() - started).total_seconds() * 1000)
                    detail = (
                        f"{exc.public_message} Diagnostic: {exc.code}." if isinstance(exc, HarnessError) else str(exc)
                    )
                    attempt_error = f"attempt {attempt}: {sanitize_error(detail, 600)}"
                    output_artifact = getattr(exc, "output", None) or getattr(result, "output", None)
                    if output_artifact is not None and self.data_dir:
                        artifact_dir = record_model_error_output(
                            self.data_dir,
                            scan_id=int(primary_scan["id"]),
                            metadata_id=job_id,
                            attempt=attempt,
                            error=exc,
                            output=output_artifact,
                            kind=f"assessment_{stage}",
                        )
                        if artifact_dir:
                            attempt_error = f"{attempt_error}; model output: {artifact_dir}"
                    attempt_errors.append(attempt_error)
                    feedback = audit.attempt_failed(attempt, exc, result=result)
                    if isinstance(exc, AssessmentOutputError):
                        feedback = list(exc.errors)
                    if isinstance(exc, HarnessError) and exc.code in RETRYABLE_RATE_LIMIT_FAILURES:
                        limited = _JobRateLimited(
                            detail,
                            retry_after_seconds=float(exc.retry_after_seconds or 0.0),
                            provider=provider,
                            account_home=account_home,
                            limit_kind=exc.code,
                        )
                        finish_error = limited
                        raise limited from exc
                    if isinstance(exc, HarnessError) and exc.code in SYSTEMIC_HARNESS_FAILURES:
                        systemic = AssessmentFailure(
                            f"{stage} job could not run the model: {exc.public_message} Diagnostic: {exc.code}."
                        )
                        finish_error = systemic
                        raise systemic from exc
                    allowed = (
                        harness_failure_retry_count(exc, retry_count, cyber_safety_retry_count)
                        if isinstance(exc, HarnessError)
                        else retry_count
                    )
                    kind = (
                        "cyber_safety_blocked"
                        if isinstance(exc, HarnessError) and exc.code == "cyber_safety_blocked"
                        else "regular"
                    )
                    failure_counts[kind] += 1
                    if failure_counts[kind] > allowed:
                        if kind == "cyber_safety_blocked":
                            # As in scans, a provider cyber-safety block stops the
                            # run for review instead of letting the remaining jobs
                            # send more requests of the same kind.
                            blocked = _JobBlocked(
                                f"{stage} job was blocked by the model provider's cybersecurity safety policy "
                                f"and the assessment was stopped for review. {exc.public_message} "
                                f"{CYBER_SAFETY_BLOCK_MARKER}."
                            )
                            finish_error = blocked
                            raise blocked from exc
                        break
            failure = _JobFailed(" | ".join(attempt_errors) or "the model did not return a usable result")
            finish_error = failure
            raise failure
        except ClaudeCredentialRateLimited as exc:
            limited = _JobRateLimited(
                str(exc),
                retry_after_seconds=exc.retry_after_seconds,
                provider="claude",
                account_home=exc.account_home,
                limit_kind=exc.limit_kind,
            )
            finish_error = limited
            raise limited from exc
        except AccountInactiveError as exc:
            finish_error = exc
            raise AssessmentFailure(sanitize_error(exc, 500)) from exc
        except (_JobFailed, _JobRateLimited, AssessmentFailure):
            raise
        except BaseException as exc:
            finish_error = exc
            raise
        finally:
            audit.finish(error=finish_error)
            if prepared is not None:
                cleanup_workspace(prepared.workspace)
            elif self.data_dir:
                cleanup_job_workspace(self.data_dir, workspace_id)
