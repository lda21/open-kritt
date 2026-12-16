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

Ranking batches run in parallel (``ENGINE_ASSESSMENT_WORKERS``): a job reserves
its targets on its job row when it is claimed, ranks them against the findings
ranked at that moment and merges its result into the current order under the
assessment row lock. The targets of a failed or split batch return to the pool
and further jobs are planned for them, so a finding only ends unranked when
its jobs failed repeatedly, and the stage plan then says so.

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
import json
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


from ..account_pool import (
    ACCOUNT_REROUTE_DELAY_SECONDS,
    AccountRequirement,
    note_account_wait,
    requirement_text,
    reset_account_wait,
)
from ..adaptive_concurrency import report_throttle
from ..claude_auth import ClaudeCredentialRateLimited
from ..db import QUOTA_RETRY_MAX_SECONDS, RATE_LIMIT_RETRY_MAX_SECONDS, rate_limit_retry_delay
from ..harnesses import (
    ACCOUNT_ACCESS_FAILURES,
    CAPACITY_RATE_LIMIT_FAILURES,
    PRECONDITION_PENDING_FAILURES,
    RETRYABLE_RATE_LIMIT_FAILURES,
    HarnessError,
    harness_failure_retry_count,
    normalize_harness_name,
)
from ..input_budget import (
    EVENT_INPUT_BUDGET_APPLIED,
    INPUT_TOO_LARGE_CODE,
    MAX_INPUT_CHARS_ENV,
    PROMPT_WRAPPER_RESERVE_CHARS,
    RETRY_FEEDBACK_RESERVE_CHARS,
    FittedPrompt,
    InputBudgetExceeded,
    max_input_chars,
    prompt_size,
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
    refresh_candidates,
    refresh_clusters,
    validate_dedupe_output,
)
from .evidence import EvidenceRoot, mask_secret_like_tokens
from .integrity import SNAPSHOT_KEY, check_integrity, failure_message, override_covers, take_snapshot
from .normalize import bounded_text, is_collectable, normalize_scan_finding
from .ranking import (
    RANKING_BATCH_SIZE,
    check_ranking_output,
    fit_ranking_prompt,
    free_batches_needed,
    job_target_ids,
    merge_batch_into_current,
    next_free_batch,
    ranking_batches_needed,
    ranking_candidates,
    ranking_pool,
    ranking_schema,
)
from .refresh import (
    REFRESHES_KEY,
    active_refresh,
    completed_rounds,
    job_refresh_round,
    plan_refresh_entry,
    refresh_history,
    refresh_key,
    refresh_rounds,
    with_refresh_entry,
)
from .report import build_report, render_markdown
from .requirements import (
    applicability_schema,
    build_applicability_prompt,
    build_requirements_prompt,
    check_applicability_output,
    check_requirements_output,
    consolidate_requirements,
    finding_advisory_requirement_ids,
    finding_requirement_ids,
    findings_by_requirement,
    requirements_schema,
    sections_to_assess,
)
from .schemas import AssessmentOutputError
from .severity import (
    check_evidence_ranking_output,
    evidence_ranking_schema,
    fit_evidence_ranking_prompt,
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
# Stages whose jobs run one at a time. Ranking batches run in parallel: each job reserves
# its own targets and merges its result into the current order (see ``_ranking_spec``).
# Only the first batch of an assessment runs alone, so the others have anchors.
SERIAL_STAGES: frozenset[str] = frozenset()
# Stages whose plan is extended when the job limit is raised after it cut the plan.
EXTENDABLE_STAGES = ("validation", "ranking", "requirements")
RANKING_GUARD_RETRIES_ENV = "ENGINE_ASSESSMENT_RANKING_GUARD_RETRIES"
EVENT_RANKING_GUARDS_RESOLVED = "ranking_guards_resolved"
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
# Account-level answers (``ACCOUNT_ACCESS_FAILURES``: model access denied, access program
# unavailable, out of usage or credits) are not among them: another account may serve the
# job, or usage returns, so the job waits (``account_unavailable``) and the assessment is
# paused for a decision only after ENGINE_ACCOUNT_WAIT_MAX_SECONDS (see account_pool.py).
SYSTEMIC_HARNESS_FAILURES = frozenset(
    {
        "access_program_unverified",
        "auth_failed",
        "configuration_error",
        "invalid_output_schema",
        "model_unavailable",
        "start_failed",
    }
)
ACCOUNT_WAIT_KIND = "account_unavailable"


class AssessmentFailure(Exception):
    """Unrecoverable assessment error; the message is stored, so it must already be sanitized."""


class _JobRateLimited(Exception):
    def __init__(
        self,
        message: str,
        *,
        retry_after_seconds: float,
        provider,
        account_home,
        limit_kind: str,
        reroute: bool = False,
        wait_exceeded: bool = False,
        wait_message: str | None = None,
        account_provider: str | None = None,
        account_requirement: AccountRequirement | None = None,
    ):
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds
        self.provider = provider
        self.account_home = account_home
        self.limit_kind = limit_kind
        # Account routing (account_pool.py): another eligible account can take the job now
        # (``reroute``), or none could for longer than the configured maximum wait.
        self.reroute = reroute
        self.wait_exceeded = wait_exceeded
        self.wait_message = wait_message
        self.account_provider = account_provider
        self.account_requirement = account_requirement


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
    # Input budget. ``input_fit`` describes how the prompt was already reduced (``None``:
    # unchanged). ``refit(body_budget)`` returns ``(prompt, report)`` for the same targets
    # within a smaller budget; it is called when the parts added around the prompt once the
    # job workspace exists make it too long.
    input_fit: dict[str, Any] | None = None
    refit: Callable[[int], tuple[str, dict[str, Any] | None]] | None = None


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


def _ranking_basis(record: dict[str, Any]) -> tuple[Any, ...]:
    """What a ranking target's level is decided on, besides the finding itself: its validation."""

    return (record.get("validation_verdict"), record.get("validation"), record.get("is_canonical"))


def _stale_ranking_targets(
    targets: list[dict[str, Any]],
    records: list[dict[str, Any]],
    *,
    stage: str | None,
    snapshot: dict[int, tuple[Any, ...]],
) -> set[int]:
    """Targets of a finished ranking job whose result must not be stored (see ``_ranking_spec``).

    All of them while the assessment is not in its ranking stage; otherwise those that are no
    longer ranking candidates or whose validation changed since the job's prompt was built.
    """

    ids = {int(record["id"]) for record in targets}
    if stage != "ranking":
        return ids
    candidates = {int(record["id"]): record for record in ranking_candidates(records)}
    return {
        finding_id
        for finding_id in ids
        if finding_id not in candidates or _ranking_basis(candidates[finding_id]) != snapshot.get(finding_id)
    }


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
    # Job workspaces are numbered from here; verification jobs use their own range.
    job_workspace_offset = ASSESSMENT_WORKSPACE_ID_OFFSET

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
                refresh = active_refresh(current)
                if refresh is not None:
                    if self._plan_refresh_stage(conn, current, stage, refresh["round"]):
                        # A refresh round: this stage plans only the work the new findings need.
                        self.store.touch(conn, assessment_id)
                        conn.commit()
                        return True
                elif self._extend_cut_plans(conn, current, stage):
                    # The job limit was raised: units a plan had skipped for it are planned now.
                    self.store.touch(conn, assessment_id)
                    conn.commit()
                    return True
                if not self.store.plan_exists(conn, assessment_id, stage):
                    specs = self._plan_stage(conn, current, stage)
                    self.store.insert_jobs(conn, assessment_id, stage, specs)
                    self.store.touch(conn, assessment_id)
                    conn.commit()
                    return True
                serial = stage in SERIAL_STAGES or (
                    stage == "ranking" and self._ranking_needs_first_batch(conn, current)
                )
                # While a refresh round runs, only its own jobs are claimed or counted: a job of an earlier
                # run that a retry re-queued must not re-validate (or re-rank) findings inside the round.
                round_number = refresh["round"] if refresh is not None else None
                job = self.store.claim_job(
                    conn, assessment_id, stage, now=self.clock(), serial=serial, refresh_round=round_number
                )
                if job is not None and stage == "ranking":
                    # Still under the assessment row lock: no other job can reserve the same findings.
                    job = self._reserve_ranking_targets(conn, assessment_id, job)
                if job is None:
                    if self.store.count_open_jobs(conn, assessment_id, stage, refresh_round=round_number):
                        conn.commit()
                        return False
                    if stage == "ranking" and self._ensure_ranking_jobs(conn, assessment_id):
                        # Findings of failed or split batches are still unranked: more jobs were planned.
                        self.store.touch(conn, assessment_id)
                        conn.commit()
                        return True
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
        catalog_pending = exc.limit_kind in PRECONDITION_PENDING_FAILURES
        if not catalog_pending:
            report_throttle(exc.limit_kind, source="assessment")  # adaptive concurrency hook
        if exc.limit_kind not in CAPACITY_RATE_LIMIT_FAILURES:
            mark_provider_account_rate_limited(exc.provider, exc.account_home)
        if exc.reroute:
            self._reroute_job(job, exc)
            return
        if exc.wait_exceeded:
            self._pause_for_account(job, exc)
            return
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
                        f"{exc.wait_message or 'Waiting for an eligible account.'} Retry scheduled: {exc}"
                        if exc.limit_kind == ACCOUNT_WAIT_KIND or exc.wait_message
                        else f"waiting for the model catalog; retry scheduled: {exc}"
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

    def _reroute_job(self, job: dict[str, Any], exc: _JobRateLimited) -> None:
        """The job's account cannot serve it, another eligible account can: retry soon, on that account."""

        with self.store.connect() as conn:
            self.store.update_job(
                conn,
                int(job["id"]),
                status="pending",
                error=sanitize_error(f"account unavailable; continuing on another eligible account: {exc}"),
                available_at=self.clock() + timedelta(seconds=ACCOUNT_REROUTE_DELAY_SECONDS),
            )
            conn.commit()
        LOGGER.warning(
            "assessment job %s: its account is unavailable (%s); retrying on another eligible account",
            job["id"],
            exc.limit_kind,
        )

    def _pause_for_account(self, job: dict[str, Any], exc: _JobRateLimited) -> None:
        """No eligible account for longer than ENGINE_ACCOUNT_WAIT_MAX_SECONDS: pause for a decision.

        The assessment is stopped, not failed: completed jobs are kept and the waiting
        jobs stay pending, so resuming it (stopped -> pending) continues where it stopped
        once an account is enabled, added or has usage again.
        """

        wait = exc.wait_message or "Waiting for an eligible account."
        message = sanitize_error(
            f"Paused: {wait} No eligible account became available within ENGINE_ACCOUNT_WAIT_MAX_SECONDS. "
            "Enable or add an account with the selected model and access program (or wait for its usage to "
            "reset), then resume the assessment."
        )
        assessment_id = int(job["assessment_id"])
        with self.store.connect() as conn:
            self.store.update_job(
                conn,
                int(job["id"]),
                status="pending",
                error=sanitize_error(f"{wait} Assessment paused: {exc}"),
                available_at=self.clock(),
            )
            pause = getattr(self.store, "pause_assessment", None)
            if callable(pause):
                pause(conn, assessment_id, message)
            conn.commit()
        reset_account_wait(exc.account_provider, exc.account_requirement)
        LOGGER.warning("security assessment %s paused: %s", assessment_id, message)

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
        refresh = active_refresh(assessment)
        if refresh is not None and stage in ("dedupe", "ranking", "report"):
            self._finalize_refresh_stage(conn, assessment, stage, refresh["round"])
        elif stage == "dedupe":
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
        elif stage == "validation":
            self._reset_stale_ranks(conn, assessment_id, refresh_round=refresh["round"] if refresh else None)
        elif stage == "ranking":
            self._note_unranked(conn, assessment_id)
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
            if job_refresh_round(job) is not None:
                # A refresh re-assessed this section: its result replaces the earlier one. When the
                # refresh job failed or was skipped the earlier result stays (the refresh notes say so).
                if job["status"] == "completed":
                    model_results.update(output.get("requirements") or {})
                    reasons.pop(section_id, None)
                continue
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
                if stage == "ranking":
                    self.store.lock_assessment(conn, int(assessment["id"]))
                if spec is not None and spec.on_failure is not None:
                    spec.on_failure(conn, message)
                self.store.update_job(conn, int(job["id"]), status="failed", error=message, finished_at=self.clock())
                if stage == "ranking":
                    # The targets of the failed job return to the pool; plan the job that ranks them.
                    self._ensure_ranking_jobs(conn, int(assessment["id"]))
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

    def _checked_member_scans(self, conn, assessment: dict[str, Any]) -> list[dict[str, Any]]:
        scan_ids = [int(value) for value in assessment.get("scan_ids") or []]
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
        return scans

    def _run_collect(self, assessment: dict[str, Any], job: dict[str, Any]) -> None:
        if job_refresh_round(job) is not None:
            self._run_refresh_collect(assessment, job)
            return
        assessment_id = int(assessment["id"])
        known = self.known_cwe_ids()
        with self.store.connect() as conn:
            scans = self._checked_member_scans(conn, assessment)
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

    def _run_refresh_collect(self, assessment: dict[str, Any], job: dict[str, Any]) -> None:
        """Collect the member-scan findings the assessment does not hold yet; nothing it holds changes."""

        assessment_id = int(assessment["id"])
        round_number = job_refresh_round(job)
        known = self.known_cwe_ids()
        with self.store.connect() as conn:
            scans = self._checked_member_scans(conn, assessment)
            existing = self.store.load_findings(conn, assessment_id)
            # What the round must leave as it is, taken before the round changes anything
            # (checked before its report is stored, see ``_check_refresh_integrity``).
            snapshot = take_snapshot(existing, round_number=round_number, taken_at=self.clock().isoformat())
            held = {
                (int(record["source_scan_id"]), int(record["source_vulnerability_id"]))
                for record in existing
                if record.get("source_kind") == "scan_finding"
                and record.get("source_scan_id") is not None
                and record.get("source_vulnerability_id") is not None
            }
            records: list[dict[str, Any]] = []
            per_scan: dict[str, int] = {}
            already = 0
            for scan in scans:
                count = 0
                for vulnerability in self.store.load_member_vulnerabilities(conn, int(scan["id"])):
                    if not is_collectable(vulnerability):
                        continue
                    if (int(scan["id"]), int(vulnerability["id"])) in held:
                        already += 1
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
            new_ids = self.store.insert_findings(conn, assessment_id, records)
            self._complete_job(
                conn,
                job,
                {
                    "refresh": round_number,
                    "collected": len(records),
                    "already_held": already,
                    "per_scan": per_scan,
                    "new_finding_ids": sorted(int(value) for value in new_ids),
                    "completeness": completeness,
                    SNAPSHOT_KEY: snapshot,
                },
            )
            conn.commit()
        LOGGER.info("assessment %s refresh %s collected %s new finding(s)", assessment_id, round_number, len(records))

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
            integrity = None
            round_number = job_refresh_round(job)
            if round_number is not None:
                # Before anything is stored: a round that changed what it must keep fails here.
                integrity = self._check_refresh_integrity(conn, current, round_number, findings, jobs)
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
                refreshes=self._report_refreshes(current, job, jobs, integrity=integrity),
            )
            markdown = render_markdown(report)
            self.store.store_report(conn, assessment_id, report, markdown)
            self._complete_job(conn, job, {"report_chars": len(markdown)})
            conn.commit()

    def _report_refreshes(
        self,
        assessment: dict[str, Any],
        job: dict[str, Any],
        jobs: list[dict[str, Any]],
        *,
        integrity: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Refresh history for the report; the round this report completes is shown as completed."""

        history = refresh_history(
            assessment.get("configuration"), [item for item in jobs if item.get("kind") == "plan"]
        )
        round_number = job_refresh_round(job)
        for item in history:
            if round_number is not None and item.get("round") == round_number:
                item.update(state="completed", completed_at=self.clock().isoformat())
                if integrity is not None:
                    item["integrity"] = integrity
        return history

    def _refresh_validation_targets(self, conn, assessment_id: int, round_number: int) -> set[int]:
        """The findings the validation jobs of refresh round ``round_number`` targeted."""

        targets: set[int] = set()
        for job in self._stage_jobs(conn, assessment_id, "validation"):
            if job_refresh_round(job) != round_number:
                continue
            targets.update(job_target_ids(job))
            target = job.get("target") if isinstance(job.get("target"), dict) else {}
            if target.get("finding_id") is not None:
                targets.add(int(target["finding_id"]))
        return targets

    def _check_refresh_integrity(
        self,
        conn,
        assessment: dict[str, Any],
        round_number: int,
        findings: list[dict[str, Any]],
        jobs: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Compare the findings with the snapshot taken when the round started (see ``integrity``).

        The result is recorded on the round in ``configuration.refreshes``. When the round changed
        or lost a decision it did not target, the result is committed and ``AssessmentFailure`` is
        raised: the assessment fails, the report job fails and the previous report stays.
        """

        assessment_id = int(assessment["id"])
        collect_key = refresh_key(round_number, "collect")
        collect = next(
            (item for item in jobs if item["stage"] == "collect" and item["target_key"] == collect_key),
            None,
        )
        output = (collect or {}).get("output_json") if isinstance((collect or {}).get("output_json"), dict) else {}
        result = check_integrity(
            output.get(SNAPSHOT_KEY),
            findings,
            targets=self._refresh_validation_targets(conn, assessment_id, round_number),
        )
        result["checked_at"] = self.clock().isoformat()
        self.store.lock_assessment(conn, assessment_id)
        current = self.store.load_assessment(conn, assessment_id) or assessment
        held = next(
            (item for item in refresh_rounds(current.get("configuration")) if item.get("round") == round_number), {}
        )
        held_integrity = held.get("integrity") if isinstance(held.get("integrity"), dict) else {}
        for key in ("overridden", "overrides"):
            # The operator's acknowledgement (and earlier ones) stay on the round.
            if key in held_integrity:
                result[key] = held_integrity[key]
        if not result["passed"] and override_covers(held_integrity.get("overridden"), result):
            result["override_applied"] = True
        rounds = [
            {**item, "integrity": result} if item.get("round") == round_number else item
            for item in refresh_rounds(current.get("configuration"))
        ]
        self.store.set_configuration_value(conn, assessment_id, REFRESHES_KEY, rounds)
        # Committed on its own: the result stays recorded whatever happens to the report.
        conn.commit()
        if result["passed"]:
            if result.get("checked"):
                LOGGER.info(
                    "assessment %s refresh %s integrity check passed (%s finding(s) compared)",
                    assessment_id,
                    round_number,
                    result.get("findings_before"),
                )
            else:
                LOGGER.warning("assessment %s refresh %s: %s", assessment_id, round_number, result.get("reason"))
            return result
        if result.get("override_applied"):
            override = result.get("overridden") or {}
            LOGGER.warning(
                "assessment %s refresh %s integrity check failed (%s violation(s)) but was acknowledged by %s at %s; "
                "the round completes",
                assessment_id,
                round_number,
                result.get("violations"),
                override.get("by"),
                override.get("at"),
            )
            return result
        message = failure_message(round_number, result)
        LOGGER.error("assessment %s: %s", assessment_id, message)
        raise AssessmentFailure(message)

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

    # -- ranking: parallel batches ------------------------------------------------------

    def ranking_guard_retries(self) -> int:
        """Whole-batch retries the per-target severity guards may cause (default: every retry).

        ``ENGINE_ASSESSMENT_RANKING_GUARD_RETRIES``: unset or ``-1`` keeps the guards as retry
        feedback until the last attempt. ``0`` lets the engine apply its guard decision to
        the first answer; schema, coverage and placement errors are retried as before.
        """

        configured = runtime_int(RANKING_GUARD_RETRIES_ENV, -1, data_dir=self.data_dir or None, minimum=-1, maximum=10)
        return self.retry_count() if configured < 0 else min(configured, self.retry_count())

    def _ranking_jobs(self, conn, assessment_id: int) -> list[dict[str, Any]]:
        loader = getattr(self.store, "load_job_targets", None) or self.store.load_jobs
        return loader(conn, assessment_id, "ranking")

    def _ranking_needs_first_batch(self, conn, assessment: dict[str, Any]) -> bool:
        """True while no finding of the assessment is ranked: the first batch runs alone."""

        counter = getattr(self.store, "count_ranked_findings", None)
        if counter is not None:
            return counter(conn, int(assessment["id"])) == 0
        return not any(
            job.get("kind") == "model" and job["status"] == "completed"
            for job in self._ranking_jobs(conn, int(assessment["id"]))
        )

    def _reserve_ranking_targets(self, conn, assessment_id: int, job: dict[str, Any]) -> dict[str, Any]:
        """Give a claimed ranking job its targets; the caller holds the assessment row lock.

        A job keeps the findings it reserved earlier (it was requeued after an engine
        restart, deferred by a rate limit or reset by a retry) as far as they are still
        unranked and no other job holds them; otherwise it takes the next free findings.
        Jobs planned before batches ran in parallel carry no reservation and get one here.
        """

        findings = self.store.load_findings(conn, assessment_id)
        jobs = self._ranking_jobs(conn, assessment_id)
        free, failures, _excluded = ranking_pool(
            findings,
            jobs,
            exclude_job_id=int(job["id"]),
            blocked_marker=CYBER_SAFETY_BLOCK_MARKER,
        )
        scope = self._ranking_refresh_scope(jobs)
        if scope is not None:
            free = [record for record in free if int(record["id"]) in scope]
        free_ids = {int(record["id"]) for record in free}
        kept = sorted(finding_id for finding_id in set(job_target_ids(job)) if finding_id in free_ids)
        if not kept:
            kept = [int(record["id"]) for record in next_free_batch(free, failures)]
        target = {**(job.get("target") if isinstance(job.get("target"), dict) else {}), "finding_ids": kept}
        self.store.update_job(conn, int(job["id"]), target=target)
        return {**job, "target": target}

    def _ensure_ranking_jobs(self, conn, assessment_id: int) -> int:
        """Plan the ranking jobs still missing for free unranked findings; returns how many were added.

        The plan has one job per full batch, so the findings of a failed or split batch
        need a further job. Call with the assessment row locked. Nothing is added when the
        stage is disabled or was cut by the job limit (the plan already says what was skipped).
        """

        jobs = self._ranking_jobs(conn, assessment_id)
        plan = next((job for job in jobs if job.get("kind") == "plan"), None)
        plan_output = (plan or {}).get("plan_output") or (plan or {}).get("output_json") or {}
        scope = self._ranking_refresh_scope(jobs)
        marker: dict[str, Any] = {"replacement": True}
        if scope is not None:
            # A refresh round ranks only its new findings, within what its own plan allowed.
            active = plan_output.get("active_refresh") or {}
            entry = plan_refresh_entry(plan_output, active.get("round")) or {}
            if int(entry.get("skipped") or 0) > 0:
                return 0
            marker["refresh"] = active.get("round")
        elif plan is None or plan_output.get("disabled") or int(plan_output.get("skipped") or 0) > 0:
            return 0
        model_jobs = [job for job in jobs if job.get("kind") == "model"]
        free, failures, _excluded = ranking_pool(
            self.store.load_findings(conn, assessment_id), model_jobs, blocked_marker=CYBER_SAFETY_BLOCK_MARKER
        )
        if scope is not None:
            free = [record for record in free if int(record["id"]) in scope]
        spare = sum(1 for job in model_jobs if job["status"] == "pending" and not job_target_ids(job))
        missing = free_batches_needed(free, failures) - spare
        if missing <= 0:
            return 0
        self._insert_ranking_jobs(conn, assessment_id, model_jobs, missing, marker)
        LOGGER.info("assessment %s: planned %s more ranking job(s) for unranked findings", assessment_id, missing)
        return missing

    def _insert_ranking_jobs(self, conn, assessment_id: int, model_jobs: list, count: int, marker: dict) -> None:
        indexes = [int((job.get("target") or {}).get("batch") or 0) for job in model_jobs]
        first = max([len(model_jobs), *indexes]) + 1
        self.store.insert_jobs(
            conn,
            assessment_id,
            "ranking",
            [
                {"target_key": f"batch-{index:04d}", "kind": "model", "target": {"batch": index, **marker}}
                for index in range(first, first + count)
            ],
        )

    # -- refresh rounds ----------------------------------------------------------------------

    @staticmethod
    def _ranking_refresh_scope(jobs: list[dict[str, Any]]) -> set[int] | None:
        """The finding ids an active refresh round ranks (``None``: no refresh is ranking)."""

        plan = next((job for job in jobs if job.get("kind") == "plan"), None)
        output = (plan or {}).get("plan_output") or (plan or {}).get("output_json") or {}
        active = output.get("active_refresh") if isinstance(output, dict) else None
        if not isinstance(active, dict):
            return None
        return {int(value) for value in active.get("finding_ids") or []}

    def _refresh_new_ids(self, conn, assessment_id: int, round_number: int) -> list[int]:
        """The findings the collect job of a refresh round added."""

        key = refresh_key(round_number, "collect")
        for job in self.store.load_jobs(conn, assessment_id, "collect"):
            if job["target_key"] == key and job["status"] == "completed":
                output = job.get("output_json") if isinstance(job.get("output_json"), dict) else {}
                return sorted(int(value) for value in output.get("new_finding_ids") or [])
        return []

    def _refresh_budget(self, conn, assessment: dict[str, Any], stage: str, *, scope: int) -> tuple[int, int]:
        """Model jobs a refresh stage may plan: the room under the job limit minus a reserve for later stages."""

        config = assessment_configuration(assessment)
        remaining = max(0, config["job_limit"] - self.store.count_model_jobs(conn, int(assessment["id"])))
        later = STAGES[STAGES.index(stage) + 1 :]
        reserve = 0
        if config["stages"].get("ranking") and "ranking" in later and scope:
            reserve += (scope + RANKING_BATCH_SIZE - 1) // RANKING_BATCH_SIZE
        if config["stages"].get("requirements") and "requirements" in later and scope:
            level = int(assessment.get("asvs_level") or 2)
            reserve += min(scope, len(self.catalog.sections(level)))
        return max(0, remaining - reserve), remaining

    def _plan_refresh_stage(self, conn, assessment: dict[str, Any], stage: str, round_number: int) -> bool:
        """Plan the work refresh round ``round_number`` needs at ``stage``, once. Call with the row locked."""

        assessment_id = int(assessment["id"])
        plan = self._plan_rows(conn, assessment_id).get(stage)
        if plan is None:
            return False
        output = plan.get("output_json") if isinstance(plan.get("output_json"), dict) else {}
        if plan_refresh_entry(output, round_number) is not None:
            return False
        specs, entry = self._refresh_specs(conn, assessment, stage, round_number, output)
        if specs:
            self.store.insert_jobs(conn, assessment_id, stage, specs)
        updated = with_refresh_entry(output, {"round": round_number, **entry})
        if stage == "ranking":
            updated["active_refresh"] = {"round": round_number, "finding_ids": entry.get("finding_ids") or []}
        self.store.update_job(conn, int(plan["id"]), output_json=updated)
        LOGGER.info(
            "assessment %s refresh %s: %s planned %s job(s), skipped %s",
            assessment_id,
            round_number,
            stage,
            entry.get("planned", 0),
            entry.get("skipped", 0),
        )
        return True

    def _refresh_specs(
        self, conn, assessment: dict[str, Any], stage: str, round_number: int, plan_output: dict[str, Any]
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        assessment_id = int(assessment["id"])
        if stage in ("collect", "surface", "report"):
            target_key = refresh_key(round_number, stage)
            return [{"target_key": target_key, "kind": "deterministic", "target": {"refresh": round_number}}], {
                "planned": 1
            }
        if stage == "tool_normalize":
            return [], {"planned": 0, "note": "tool output is not imported again by a refresh"}
        if stage == "applicability":
            return [], {"planned": 0, "note": "the section applicability decided earlier is reused"}
        if plan_output.get("disabled"):
            return [], {"planned": 0, "disabled": True, "note": f"{stage} stage disabled by configuration"}

        findings = self.store.load_findings(conn, assessment_id)
        by_id = {int(record["id"]): record for record in findings}
        new_ids = [item for item in self._refresh_new_ids(conn, assessment_id, round_number) if item in by_id]
        new_set = set(new_ids)

        def keyed(spec: dict[str, Any]) -> dict[str, Any]:
            return {
                **spec,
                "target_key": refresh_key(round_number, spec["target_key"]),
                "target": {**(spec.get("target") or {}), "refresh": round_number},
            }

        if stage == "dedupe":
            pending = [item for item in new_ids if by_id[item].get("is_canonical") is None]
            attached, representatives, anchors = refresh_candidates(findings, pending)
            new_reps = {int(record["id"]) for record in representatives}
            blocks = [
                block
                for block in candidate_blocks(
                    [*anchors, *representatives], component_names=known_component_names(findings)
                )
                if new_reps & set(block)
            ]
            budget, remaining = self._refresh_budget(conn, assessment, stage, scope=len(new_reps))
            planned, skipped = blocks[:budget], blocks[budget:]
            covered = {item for block in planned for item in block}
            not_compared = sorted({item for block in skipped for item in block if item in new_reps} - covered)
            return [
                keyed({"target_key": _block_key(block), "kind": "model", "target": {"finding_ids": sorted(block)}})
                for block in planned
            ], {
                "planned": len(planned),
                "skipped": len(skipped),
                "skipped_reason": "job_limit" if skipped else None,
                "new_findings": len(pending),
                "exact_matches": len(attached),
                "not_compared_finding_ids": not_compared,
                "budget": budget,
                "remaining": remaining,
            }

        if stage == "validation":
            targeted: set[int] = set()
            for job in self._stage_jobs(conn, assessment_id, "validation"):
                targeted.update(job_target_ids(job))
                target = job.get("target") if isinstance(job.get("target"), dict) else {}
                if target.get("finding_id") is not None:
                    targeted.add(int(target["finding_id"]))
            scope = [
                record
                for record in findings
                if int(record["id"]) in new_set
                and record.get("is_canonical") is True
                and record.get("validation_verdict") is None
                and int(record["id"]) not in targeted
            ]
            member_counts: dict[int, int] = {}
            for record in findings:
                if record.get("canonical_id") is not None:
                    member_counts[int(record["canonical_id"])] = member_counts.get(int(record["canonical_id"]), 0) + 1
            units = validation_units(scope, member_counts)
            budget, remaining = self._refresh_budget(conn, assessment, stage, scope=len(scope))
            planned, skipped = units[:budget], [record for unit in units[budget:] for record in unit]
            return [keyed(validation_job_row(unit)) for unit in planned], {
                "planned": len(planned),
                "planned_findings": sum(len(unit) for unit in planned),
                "finding_ids": sorted(int(record["id"]) for record in scope),
                "skipped": len(skipped),
                "skipped_finding_ids": [int(record["id"]) for record in skipped],
                "skipped_reason": "job_limit" if skipped else None,
                "budget": budget,
                "remaining": remaining,
            }

        if stage == "ranking":
            scope_ids = [
                int(record["id"])
                for record in ranking_candidates(findings)
                if int(record["id"]) in new_set and record.get("rank") is None
            ]
            needed = (len(scope_ids) + RANKING_BATCH_SIZE - 1) // RANKING_BATCH_SIZE
            budget, remaining = self._refresh_budget(conn, assessment, stage, scope=len(scope_ids))
            planned_count = min(needed, budget)
            return [
                keyed({"target_key": f"batch-{index:04d}", "kind": "model", "target": {"batch": index}})
                for index in range(1, planned_count + 1)
            ], {
                "planned": planned_count,
                "finding_ids": scope_ids,
                "skipped": needed - planned_count,
                "skipped_reason": "job_limit" if needed > planned_count else None,
                "budget": budget,
                "remaining": remaining,
            }

        if stage == "requirements":
            level = int(assessment.get("asvs_level") or 2)
            affected: set[str] = set()
            for record in findings:
                if (
                    int(record["id"]) not in new_set
                    or record.get("is_canonical") is not True
                    or record.get("validation_verdict") == "false_positive"
                ):
                    continue
                for requirement_id in [
                    *finding_requirement_ids(record, self.catalog, level),
                    *finding_advisory_requirement_ids(record, self.catalog, level),
                ]:
                    requirement = self.catalog.requirement(requirement_id)
                    if requirement is not None:
                        affected.add(requirement.section_id)
            decisions = self._applicability_decisions(conn, assessment_id)
            assessable = [
                section
                for section in sections_to_assess(self.catalog, level, decisions)
                if section["section_id"] in affected
            ]
            assessable_ids = {section["section_id"] for section in assessable}
            budget, remaining = self._refresh_budget(conn, assessment, stage, scope=len(assessable))
            planned, skipped = assessable[:budget], assessable[budget:]
            return [
                keyed(
                    {
                        "target_key": f"section-{section['section_id']}",
                        "kind": "model",
                        "target": {"section_id": section["section_id"]},
                    }
                )
                for section in planned
            ], {
                "planned": len(planned),
                "affected_section_ids": sorted(affected),
                "not_applicable_section_ids": sorted(affected - assessable_ids),
                "skipped": len(skipped),
                "skipped_section_ids": [section["section_id"] for section in skipped],
                "skipped_reason": "job_limit" if skipped else None,
                "budget": budget,
                "remaining": remaining,
            }
        raise AssessmentFailure(f"unknown assessment stage {stage!r}")

    def _finalize_refresh_stage(self, conn, assessment: dict[str, Any], stage: str, round_number: int) -> None:
        assessment_id = int(assessment["id"])
        plan = self._plan_rows(conn, assessment_id).get(stage)
        output = dict(plan.get("output_json") or {}) if plan else {}
        entry = dict(plan_refresh_entry(output, round_number) or {"round": round_number})
        if stage == "dedupe":
            findings = self.store.load_findings(conn, assessment_id)
            by_id = {int(record["id"]): record for record in findings}
            pending = [
                item
                for item in self._refresh_new_ids(conn, assessment_id, round_number)
                if item in by_id and by_id[item].get("is_canonical") is None
            ]
            confirmed: list[dict[str, Any]] = []
            gap_groups: list[dict[str, Any]] = []
            related: list[dict[str, Any]] = []
            for job in self.store.load_jobs(conn, assessment_id, "dedupe"):
                if (
                    job.get("kind") == "model"
                    and job["status"] == "completed"
                    and job_refresh_round(job) == round_number
                ):
                    job_output = job.get("output_json") or {}
                    confirmed.extend(job_output.get("clusters") or [])
                    gap_groups.extend(job_output.get("control_gap_groups") or [])
                    related.extend(job_output.get("related") or [])
            fields, extended, notes = refresh_clusters(
                findings,
                pending,
                confirmed=confirmed,
                cluster_prefix=f"assessment-{assessment_id}",
                control_gap_groups=gap_groups,
                related=related,
            )
            for finding_id, values in fields.items():
                self.store.update_finding(conn, finding_id, **values)
            for canonical_id, members in extended.items():
                details = by_id[canonical_id].get("dedupe_details")
                details = dict(details) if isinstance(details, dict) else {}
                details["member_ids"] = sorted({*(details.get("member_ids") or [canonical_id]), *members})
                details["added_by_refresh"] = sorted({*(details.get("added_by_refresh") or []), *members})
                self.store.update_finding(conn, canonical_id, dedupe_details=details)
            entry.update(
                new_canonical=sum(1 for values in fields.values() if values.get("is_canonical")),
                joined_existing=sum(len(members) for members in extended.values()),
                notes=notes,
            )
        elif stage == "ranking":
            self._note_unranked(conn, assessment_id)
            plan = self._plan_rows(conn, assessment_id).get(stage)
            output = dict(plan.get("output_json") or {}) if plan else {}
            scope = {int(value) for value in (output.get("active_refresh") or {}).get("finding_ids") or []}
            ranked = {
                int(record["id"])
                for record in self.store.load_findings(conn, assessment_id)
                if record.get("rank") is not None
            }
            entry["ranked"] = len(scope & ranked)
            entry["unranked_finding_ids"] = sorted(scope - ranked)
            output.pop("active_refresh", None)
        elif stage == "report":
            current = self.store.load_assessment(conn, assessment_id) or assessment
            rounds = completed_rounds(
                current.get("configuration"), round_number, {"completed_at": self.clock().isoformat()}
            )
            self.store.set_configuration_value(conn, assessment_id, REFRESHES_KEY, rounds)
            # The round is complete and its integrity result is recorded: the snapshot is not needed again.
            collect_key = refresh_key(round_number, "collect")
            for job in self.store.load_jobs(conn, assessment_id, "collect"):
                job_output = job.get("output_json") if isinstance(job.get("output_json"), dict) else {}
                if job["target_key"] == collect_key and SNAPSHOT_KEY in job_output:
                    trimmed = {key: value for key, value in job_output.items() if key != SNAPSHOT_KEY}
                    self.store.update_job(conn, int(job["id"]), output_json=trimmed)
        if plan is not None:
            self.store.update_job(conn, int(plan["id"]), output_json=with_refresh_entry(output, entry))

    # -- plans cut by the job limit ---------------------------------------------------------

    def _plan_rows(self, conn, assessment_id: int) -> dict[str, dict[str, Any]]:
        loader = getattr(self.store, "load_plan_rows", None)
        rows = (
            loader(conn, assessment_id)
            if loader is not None
            else [job for job in self.store.load_jobs(conn, assessment_id) if job.get("kind") == "plan"]
        )
        return {row["stage"]: row for row in rows}

    def _stage_jobs(self, conn, assessment_id: int, stage: str) -> list[dict[str, Any]]:
        loader = getattr(self.store, "load_job_targets", None) or self.store.load_jobs
        return [job for job in loader(conn, assessment_id, stage) if job.get("kind") == "model"]

    def _extend_cut_plans(self, conn, assessment: dict[str, Any], stage: str) -> bool:
        """Plan the units a stage plan skipped for the job limit, once the limit allows them.

        The limit is ``configuration.job_limit`` of the assessment and is read here each
        time, so raising it on an assessment in flight is enough. The plan of the current
        stage is extended in place. A validation plan is also extended while the assessment
        is in its ranking stage: the assessment then returns to validation, the ranking
        jobs wait, and findings ranked before they were validated are ranked again (see
        ``_reset_stale_ranks``). Later stages build on validation and ranking, so nothing
        is extended behind them. Dedupe results are never touched. Call with the row locked.
        """

        if stage not in EXTENDABLE_STAGES:
            return False
        plans = self._plan_rows(conn, int(assessment["id"]))
        for candidate in EXTENDABLE_STAGES:
            if candidate != stage and not (candidate == "validation" and stage == "ranking"):
                continue
            plan = plans.get(candidate)
            output = plan.get("output_json") if plan and isinstance(plan.get("output_json"), dict) else {}
            if output.get("skipped_reason") != "job_limit" or int(output.get("skipped") or 0) <= 0:
                continue
            added = self._extend_plan(conn, assessment, candidate, plan, dict(output))
            if added:
                LOGGER.info(
                    "assessment %s: the job limit allows %s more %s job(s); the plan was extended",
                    assessment["id"],
                    added,
                    candidate,
                )
                if candidate != stage:
                    self.store.set_stage(conn, int(assessment["id"]), candidate)
                return True
        return False

    def _extend_plan(self, conn, assessment: dict[str, Any], stage: str, plan: dict, output: dict[str, Any]) -> int:
        assessment_id = int(assessment["id"])
        # Checked on every unit of work while a plan stays cut: without room under the limit,
        # return before loading the findings (thousands of rows, under the assessment row lock).
        if assessment_configuration(assessment)["job_limit"] <= self.store.count_model_jobs(conn, assessment_id):
            return 0
        findings = self.store.load_findings(conn, assessment_id)
        canonical = [record for record in findings if record.get("is_canonical") is not False]
        budget, remaining = self._budget(conn, assessment, stage, canonical_count=len(canonical))
        if budget <= 0:
            return 0
        jobs = self._stage_jobs(conn, assessment_id, stage)
        known = {job["target_key"] for job in jobs}
        extension: dict[str, Any] = {}
        if stage == "validation":
            member_counts: dict[int, int] = {}
            for record in findings:
                if record.get("canonical_id") is not None:
                    member_counts[int(record["canonical_id"])] = member_counts.get(int(record["canonical_id"]), 0) + 1
            rows = [(unit, validation_job_row(unit)) for unit in validation_units(canonical, member_counts)]
            missing = [(unit, row) for unit, row in rows if row["target_key"] not in known]
            added = missing[:budget]
            if not added:
                return 0
            self.store.insert_jobs(conn, assessment_id, stage, [row for _unit, row in added])
            added_ids = sorted(int(record["id"]) for unit, _row in added for record in unit)
            skipped_ids = [int(record["id"]) for unit, _row in missing[budget:] for record in unit]
            skipped = len(skipped_ids)
            output["planned_findings"] = int(output.get("planned_findings") or 0) + len(added_ids)
            output["skipped_finding_ids"] = skipped_ids
            # Findings ranked before this validation are ranked again once it is done.
            output["rerank_finding_ids"] = sorted({*(output.get("rerank_finding_ids") or []), *added_ids})
        elif stage == "ranking":
            free, failures, _excluded = ranking_pool(findings, jobs, blocked_marker=CYBER_SAFETY_BLOCK_MARKER)
            spare = sum(1 for job in jobs if job["status"] == "pending" and not job_target_ids(job))
            needed = free_batches_needed(free, failures) - spare
            added = list(range(max(0, min(needed, budget))))
            skipped = max(0, needed - len(added))
            if not added and skipped:
                return 0
            if added:
                self._insert_ranking_jobs(conn, assessment_id, jobs, len(added), {"extension": True})
            extension["note"] = "the pending jobs cover every unranked finding" if not added else None
        else:
            level = int(assessment.get("asvs_level") or 2)
            sections = sections_to_assess(self.catalog, level, self._applicability_decisions(conn, assessment_id))
            missing = [section for section in sections if f"section-{section['section_id']}" not in known]
            added = missing[:budget]
            if not added:
                return 0
            self.store.insert_jobs(
                conn,
                assessment_id,
                stage,
                [
                    {
                        "target_key": f"section-{section['section_id']}",
                        "kind": "model",
                        "target": {"section_id": section["section_id"]},
                    }
                    for section in added
                ],
            )
            output["skipped_section_ids"] = [section["section_id"] for section in missing[budget:]]
            skipped = len(output["skipped_section_ids"])
        output.update(
            planned=int(output.get("planned") or 0) + len(added),
            skipped=skipped,
            skipped_reason="job_limit" if skipped else None,
            budget=budget,
            remaining=remaining,
        )
        extensions = [*(output.get("extensions") or [])]
        extensions.append(
            {
                "at": self.clock().isoformat(),
                "job_limit": assessment_configuration(assessment)["job_limit"],
                "added": len(added),
                "still_skipped": skipped,
                **{key: value for key, value in extension.items() if value},
            }
        )
        output["extensions"] = extensions
        self.store.update_job(conn, int(plan["id"]), output_json=output)
        # At least one unit was added, or the ranking plan is no longer cut and its pending jobs suffice.
        return max(1, len(added))

    def _reset_stale_ranks(self, conn, assessment_id: int, *, refresh_round: int | None = None) -> None:
        """After validation: drop ranks that no longer hold, so ranking covers those findings again.

        That is a finding ranked before a validation planned later (``rerank_finding_ids``
        of the plan: its severity was decided without its verdict and evidence), and a
        ranked finding that is a false positive now (it is not ranked at all).

        ``rerank_finding_ids`` is consumed here: it names the findings one plan extension
        validated late, and they are ranked again in the ranking stage that follows. Kept on
        the plan it would drop the same ranks at every later validation, when nothing ranks
        those findings again.

        In a refresh round (``refresh_round``) the ranks of the assessment are kept: the round
        validates and ranks only its own findings. Only a ranked finding one of the round's
        validation jobs targeted, or one that is a false positive now, loses its rank; a
        ``rerank_finding_ids`` left by the original run is not applied.
        """

        plan = self._plan_rows(conn, assessment_id).get("validation")
        output = plan.get("output_json") if plan and isinstance(plan.get("output_json"), dict) else {}
        if refresh_round is None:
            rerank = {int(value) for value in output.get("rerank_finding_ids") or []}
        else:
            rerank = self._refresh_validation_targets(conn, assessment_id, refresh_round)
        reset: list[int] = []
        for record in self.store.load_findings(conn, assessment_id):
            if record.get("rank") is None:
                continue
            finding_id = int(record["id"])
            if finding_id in rerank or record.get("validation_verdict") == "false_positive":
                self.store.update_finding(conn, finding_id, rank=None, impact_level=None, severity=None)
                reset.append(finding_id)
        if plan is None:
            return
        if refresh_round is not None:
            if reset:
                entry = dict(plan_refresh_entry(output, refresh_round) or {"round": refresh_round})
                entry["ranks_reset_finding_ids"] = reset
                self.store.update_job(conn, int(plan["id"]), output_json=with_refresh_entry(output, entry))
        elif reset or "rerank_finding_ids" in output:
            updated = {key: value for key, value in output.items() if key != "rerank_finding_ids"}
            if reset:
                updated["ranks_reset_finding_ids"] = sorted({*(output.get("ranks_reset_finding_ids") or []), *reset})
            self.store.update_job(conn, int(plan["id"]), output_json=updated)
        if reset:
            LOGGER.info("assessment %s: %s finding(s) are ranked again after validation", assessment_id, len(reset))

    def _note_unranked(self, conn, assessment_id: int) -> None:
        """Record on the ranking plan which findings end the stage unranked, and why.

        A note of an earlier ranking stage (the original run or a refresh round) is dropped
        once every finding is ranked: the report shows the note of the plan as it is.
        """

        jobs = self._ranking_jobs(conn, assessment_id)
        plan = next((job for job in jobs if job.get("kind") == "plan"), None)
        if plan is None:
            return
        plan_output = dict(plan.get("plan_output") or plan.get("output_json") or {})
        if plan_output.get("disabled"):
            return
        findings = self.store.load_findings(conn, assessment_id)
        _free, _failures, excluded = ranking_pool(
            findings, [job for job in jobs if job.get("kind") == "model"], blocked_marker=CYBER_SAFETY_BLOCK_MARKER
        )
        unranked = [int(record["id"]) for record in ranking_candidates(findings) if record.get("rank") is None]
        if not unranked:
            if "unranked_finding_ids" in plan_output:
                plan_output.pop("unranked_finding_ids")
                plan_output.pop("note", None)
                self.store.update_job(conn, int(plan["id"]), output_json=plan_output)
            return
        reasons = sorted({excluded.get(finding_id, "no ranking job was run for it") for finding_id in unranked})
        plan_output["unranked_finding_ids"] = unranked
        plan_output["note"] = f"{len(unranked)} finding(s) were not ranked: {'; '.join(reasons)}"
        self.store.update_job(conn, int(plan["id"]), output_json=plan_output)
        LOGGER.warning("assessment %s: %s", assessment_id, plan_output["note"])

    def _ranking_spec(self, assessment, job, evidence_root) -> ModelJobSpec | None:
        assessment_id = int(assessment["id"])
        config = assessment_configuration(assessment)
        with self.store.connect() as conn:
            findings = self.store.load_findings(conn, assessment_id)
            ranker = self._resolve_ranker(conn, assessment, config)
        candidates = ranking_candidates(findings)
        reserved = set(job_target_ids(job))
        targets = [record for record in candidates if record.get("rank") is None and int(record["id"]) in reserved]
        if not targets:
            return None
        # The anchor snapshot: everything ranked now. Batches that finish meanwhile are
        # merged with this batch's result when it is applied.
        anchors = sorted(
            (record for record in candidates if record.get("rank") is not None),
            key=lambda record: (int(record["rank"]), int(record["id"])),
        )
        snapshot_anchor_ids = [int(record["id"]) for record in anchors]
        ranker_info = (
            {"id": ranker.get("id"), "name": ranker.get("name"), "scoring": ranker.get("scoring") or "definitions"}
            if ranker
            else None
        )

        evidence_scoring = is_evidence_scoring(ranker)
        schema = evidence_ranking_schema() if evidence_scoring else ranking_schema()
        ranker_text = str((ranker or {}).get("content") or "")
        members_by_canonical: dict[int, list[dict[str, Any]]] = {}
        for record in findings:
            if record.get("is_canonical") is False and record.get("canonical_id") is not None:
                members_by_canonical.setdefault(int(record["canonical_id"]), []).append(record)
        context_present = bool(str(config["deployment_context"] or "").strip())
        offered = len(targets)

        # Input budget: every ranked finding is an anchor of the next batches, so the prompt
        # grows with the assessment. The prompt is built when the job starts, so this also
        # covers jobs planned before the budget existed. An oversized batch is split (the
        # other targets return to the pool for another job) and anchors are shortened or
        # sampled; no finding is dropped and every anchor keeps its place.
        def fit(budget: int, *, batch_targets: list[dict[str, Any]], allow_split: bool) -> FittedPrompt:
            if evidence_scoring:
                return fit_evidence_ranking_prompt(
                    target_context=target_context(assessment),
                    ranker_text=ranker_text,
                    anchors=anchors,
                    targets=batch_targets,
                    budget=budget,
                    members_by_canonical=members_by_canonical,
                    deployment_context=config["deployment_context"],
                    attacker_model=attacker_model_text(config["attacker_model"]),
                    allow_split=allow_split,
                )
            return fit_ranking_prompt(
                target_context=target_context(assessment)
                + "\n\n"
                + operator_context_text(config["deployment_context"]),
                ranker_text=ranker_text,
                anchors=anchors,
                targets=batch_targets,
                budget=budget,
                allow_split=allow_split,
            )

        try:
            fitted = fit(self._prompt_body_budget(schema), batch_targets=targets, allow_split=True)
        except InputBudgetExceeded as exc:
            raise _JobFailed(self._input_too_large_message("ranking", exc)) from exc
        targets = fitted.targets
        target_snapshot = {int(record["id"]): _ranking_basis(record) for record in targets}
        if len(targets) < offered:
            # The batch was split: release the other targets and plan the job that ranks them.
            with self.store.connect() as conn:
                self.store.lock_assessment(conn, assessment_id)
                kept = {**(job.get("target") or {}), "finding_ids": [int(record["id"]) for record in targets]}
                self.store.update_job(conn, int(job["id"]), target=kept)
                self._ensure_ranking_jobs(conn, assessment_id)
                conn.commit()
        # ``shown`` is None while the model sees every anchor.
        batch: dict[str, Any] = {"shown": fitted.anchors if fitted.report else None, "fit": fitted.report}

        def refit(budget: int) -> tuple[str, dict[str, Any] | None]:
            # Same targets, smaller budget: only anchors and field lengths may change.
            again = fit(budget, batch_targets=targets, allow_split=False)
            report = again.report
            if report is not None:
                report = {
                    **report,
                    "targets_offered": offered,
                    "targets_left_for_later_batches": offered - len(targets),
                }
            batch.update(shown=again.anchors if again.report else None, fit=report or batch["fit"])
            return again.prompt, report

        def apply(conn, output: dict[str, Any]) -> None:
            # Other batches may have been merged since the snapshot: merge into the order as
            # it is now, under the assessment row lock, so no two batches interleave.
            current = self.store.lock_assessment(conn, assessment_id)
            records = self.store.load_findings(conn, assessment_id)
            # A target whose validation changed since this job built its prompt (the job ran
            # while the assessment went back to validation) or that is no longer a ranking
            # candidate (now a false positive) is not stored: its level was decided on facts
            # that no longer hold. It returns to the pool and a further job ranks it.
            stale = _stale_ranking_targets(
                targets, records, stage=(current or {}).get("stage"), snapshot=target_snapshot
            )
            updates = [
                update for update in output["updates"] if "impact_level" not in update or int(update["id"]) not in stale
            ]
            stored = merge_batch_into_current(
                records,
                updates,
                snapshot_anchor_ids=snapshot_anchor_ids,
                sort_by_level=evidence_scoring,
            )
            if stale:
                output["stale_targets"] = sorted(stale)
                LOGGER.warning(
                    "assessment %s ranking job %s: %s target(s) changed while it ran and were not stored",
                    assessment_id,
                    job["id"],
                    len(stale),
                )
            for update in stored:
                fields = {"rank": update["rank"]}
                if "impact_level" in update:
                    fields["impact_level"] = update["impact_level"]
                    fields["severity"] = update["severity"]
                self.store.update_finding(conn, int(update["id"]), **fields)
            # The job output keeps what was stored: the targets and every rank that moved.
            output["updates"] = stored
            output["anchors_in_snapshot"] = len(snapshot_anchor_ids)

        guard_retries = self.ranking_guard_retries()
        guard_rejections = {"count": 0}

        def output_for(updates: list[dict[str, Any]], resolutions: list[dict[str, Any]] | None = None) -> dict:
            output: dict[str, Any] = {"updates": updates, "ranker": ranker_info}
            if batch["fit"]:
                output["input_budget"] = batch["fit"]
            if resolutions:
                # Targets whose level the engine's guards decided instead of another retry.
                output["guard_resolutions"] = resolutions
            return output

        if evidence_scoring:

            def check_evidence(payload: Any, final: bool) -> dict[str, Any]:
                early = not final and guard_rejections["count"] >= guard_retries
                resolutions: list[dict[str, Any]] = []
                try:
                    updates = check_evidence_ranking_output(
                        payload,
                        anchors=anchors,
                        targets=targets,
                        findings=findings,
                        ranker=ranker,
                        deployment_context_present=context_present,
                        evidence_root=evidence_root,
                        final_attempt=final,
                        shown_anchors=batch["shown"],
                        resolved_without_retry=early,
                        resolutions=resolutions,
                    )
                except AssessmentOutputError as exc:
                    if getattr(exc, "guard_problems", False):
                        guard_rejections["count"] += 1
                    raise
                return output_for(updates, resolutions)

            return ModelJobSpec(
                prompt=fitted.prompt,
                schema=schema,
                check=check_evidence,
                apply=apply,
                input_fit=fitted.report,
                refit=refit,
            )

        return ModelJobSpec(
            prompt=fitted.prompt,
            schema=schema,
            check=lambda payload, final: output_for(
                check_ranking_output(
                    payload, anchors=anchors, targets=targets, ranker=ranker_info, shown_anchors=batch["shown"]
                )
            ),
            apply=apply,
            input_fit=fitted.report,
            refit=refit,
        )

    # -- input budget -------------------------------------------------------------------

    def _max_input_chars(self) -> int:
        return max_input_chars(self.data_dir or None)

    def _prompt_body_budget(self, schema: dict[str, Any]) -> int:
        """Budget for a prompt body before its job workspace exists.

        The schema instructions are counted exactly; the workspace context is estimated.
        ``_run_model_job`` checks the assembled prompt against the exact budget again.
        """

        wrapper = prompt_size(append_schema_prompt("", schema)) + PROMPT_WRAPPER_RESERVE_CHARS
        return self._max_input_chars() - RETRY_FEEDBACK_RESERVE_CHARS - wrapper

    def _input_too_large_message(self, stage: str, exc: InputBudgetExceeded) -> str:
        return (
            f"The {stage} prompt cannot be brought within the input budget "
            f"({MAX_INPUT_CHARS_ENV}={self._max_input_chars()}): {exc} "
            f"The model was not called. Diagnostic: {INPUT_TOO_LARGE_CODE}."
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

    def _job_rate_limited(
        self, exc: HarnessError, detail: str, selection: ModelSelection, provider, account_home
    ) -> _JobRateLimited:
        """Defer a job for a limit or an account-level answer; never fail the assessment for it."""

        requirement = getattr(exc, "account_requirement", None) or AccountRequirement(
            model=selection.model, access_program=selection.access_program
        )
        account_provider = getattr(exc, "account_provider", None) or selection.model_provider
        limit_kind = exc.code if exc.code in RETRYABLE_RATE_LIMIT_FAILURES else ACCOUNT_WAIT_KIND
        wait_message = getattr(exc, "wait_message", None)
        wait_exceeded = bool(getattr(exc, "wait_exceeded", False))
        if limit_kind == ACCOUNT_WAIT_KIND and not hasattr(exc, "reroute"):
            # Not routed by account_pool (no account binding): wait the same way.
            wait_message = f"Waiting for {requirement_text(requirement)}."
            wait_exceeded = note_account_wait(account_provider, requirement, data_dir=self.data_dir or None)
        retry_after = exc.retry_after_seconds
        if retry_after is None and limit_kind == ACCOUNT_WAIT_KIND:
            retry_after = MIN_RATE_LIMIT_DELAY_SECONDS
        return _JobRateLimited(
            detail,
            retry_after_seconds=float(retry_after or 0.0),
            provider=provider,
            account_home=account_home,
            limit_kind=limit_kind,
            reroute=bool(getattr(exc, "reroute", False)),
            wait_exceeded=wait_exceeded,
            wait_message=wait_message,
            account_provider=account_provider,
            account_requirement=requirement,
        )

    def _prepare_model_job_workspace(self, job: dict[str, Any], **arguments: Any):
        """The job's workspace: a private physical copy (or image) of the scan's repositories."""

        return self.prepare_workspace(**arguments)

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
        workspace_id = self.job_workspace_offset + job_id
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
            prepared = self._prepare_model_job_workspace(
                job,
                data_dir=self.data_dir,
                checkout_cache_dir=getattr(self.config, "checkout_cache_dir", None),
                metadata_id=workspace_id,
                scan=scan_for_workspace,
                github_token=getattr(self.config, "github_token", None),
                agent_skills=[],
                harness_name=harness_name,
                model_provider=selection.model_provider,
                use_snapshot_image=image_workspace_enabled(data_dir=self.data_dir or None),
                account_requirement=AccountRequirement(model=selection.model, access_program=selection.access_program),
            )
            workspace_context = workspace_prompt_context(prepared.layout, prepared.manifest_json)

            def assemble(body: str) -> str:
                return "\n\n".join(
                    part for part in (workspace_context, append_schema_prompt(body, spec.schema)) if part
                )

            final_prompt = assemble(spec.prompt)
            # Input budget: the exact check, now that the parts added around the prompt are
            # known. A retry may append bounded validation feedback, so room is kept for it.
            input_budget = self._max_input_chars()
            prompt_budget = input_budget - RETRY_FEEDBACK_RESERVE_CHARS
            input_fit = spec.input_fit
            if spec.refit is not None and prompt_size(final_prompt) > prompt_budget:
                try:
                    body, refit_report = spec.refit(prompt_budget - prompt_size(assemble("")))
                    final_prompt = assemble(body)
                    input_fit = refit_report or input_fit
                    if prompt_size(final_prompt) > prompt_budget:
                        raise InputBudgetExceeded(size=prompt_size(final_prompt), budget=prompt_budget)
                except InputBudgetExceeded as exc:
                    failure = _JobFailed(self._input_too_large_message(stage, exc))
                    finish_error = failure
                    raise failure from exc
            if input_fit:
                LOGGER.warning(
                    "assessment %s %s job %s: prompt reduced to fit the input budget: %s",
                    assessment_id,
                    stage,
                    job_id,
                    json.dumps(input_fit, sort_keys=True),
                )
                audit.record(EVENT_INPUT_BUDGET_APPLIED, input_fit)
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
                        if spec.refit is not None and prompt_size(attempt_prompt) > input_budget:
                            # Never reached with the bounded feedback; the budget still wins.
                            attempt_prompt = final_prompt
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
                    if isinstance(output, dict) and output.get("guard_resolutions"):
                        audit.record(
                            EVENT_RANKING_GUARDS_RESOLVED,
                            {"targets": output["guard_resolutions"]},
                            attempt=attempt,
                        )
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
                    if isinstance(exc, HarnessError) and (
                        exc.code in RETRYABLE_RATE_LIMIT_FAILURES or exc.code in ACCOUNT_ACCESS_FAILURES
                    ):
                        limited = self._job_rate_limited(exc, detail, selection, provider, account_home)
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
