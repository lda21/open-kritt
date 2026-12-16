"""Engine side of verification runs: one second-opinion validation job per target finding.

Jobs are claimed from ``workflows.assessment_finding_verifications`` with
``FOR UPDATE SKIP LOCKED`` and executed through the assessment processor's model
job machinery (``AssessmentProcessor._run_model_job``): the same job workspace
preparation, provider-specific runner isolation and egress policy, account
routing (per-account limits, availability, usage-limit waits), input budget,
retry policy and audit trail as the assessment's own validation jobs. The
prompt, schema and output checks are the validation stage's.

What differs from an assessment validation job:

* the model is the run's selection, never the assessment's. A Codex access
  program is passed exactly as stored on the run (fail closed: an unknown
  program, or a program on a provider that has none, fails the run before any
  request is sent; there is no fallback to standard access or another program);
* the result is written to the verification row only. Nothing here writes the
  assessment's findings, jobs or stage;
* a provider refusal (cyber-safety block) is never retried, whatever
  ``ENGINE_CYBER_SAFETY_RETRY_COUNT`` says: the job is recorded ``refused`` and
  the run is stopped for review. Resuming the run never resends a refused job,
  and a refused job is never routed to another provider. Besides the shared
  classifier's cyber-safety block, every answer of the harness is checked for
  a model refusal (Claude ``stop_reason: refusal`` or a refusal content block,
  a usage-policy refusal, or a plain "I can't help with that" answer instead of
  JSON); a detected refusal is treated as that block (:class:`RefusalGuard`);
* the prompt and schema add the second model's own impact level, rated with
  the level definitions of the assessment's severity ranker; the validation
  part of the answer is checked exactly like a validation job's, and a missing
  or invalid level is stored as ``None`` with a reason without failing the
  verdict (the primary validation prompt and contract are not changed);
* systemic failures (authentication, unverified access program, model not
  available) fail the run, not the assessment;
* with ``ENGINE_VERIFICATION_SHARED_WORKSPACE`` on (and the copy workspace mode),
  the jobs of a run do not copy the repository each: the run prepares one source
  tree (``VERIFICATION_SOURCE_WORKSPACE_OFFSET + run id``) that every job's runner
  mounts read-only at ``/workspace``; each job still gets its own private home
  (credentials, config) under its own uid. The tree lives as long as the run's
  evidence workspace and is rebuilt on the first job after a restart or resume.

Jobs left ``running`` by an engine that stopped are requeued at the next pass
(checkpoint/resume): completed jobs are never rerun.

Logs carry ids, counts and error classes only, never finding content.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any

from ..account_pool import ACCOUNT_REROUTE_DELAY_SECONDS, reset_account_wait
from ..adaptive_concurrency import report_throttle
from ..claude_auth import ClaudeCredentialBusy
from ..codex_access import CONFIGURATION_KEY, normalize_access_program
from ..harnesses import CAPACITY_RATE_LIMIT_FAILURES, PRECONDITION_PENDING_FAILURES, HarnessError
from ..job_audit import _REFUSAL_TEXT_RE, summarize_harness_result_output
from ..neutral_ranker import DEFAULT_NEUTRAL_LEVEL_DEFINITIONS
from ..runtime_config import runtime_value
from ..workspace import (
    SharedWorkspaceTree,
    cleanup_job_workspace,
    image_workspace_enabled,
    mark_provider_account_rate_limited,
    prepare_dependency_workspace,
    prepare_shared_tree_job_workspace,
    shared_workspace_tree,
)
from .catalog import AsvsCatalog
from .evidence import EvidenceRoot
from .processor import (
    ACCOUNT_RATE_LIMIT_FAILURES,
    ACCOUNT_WAIT_KIND,
    CYBER_SAFETY_BLOCK_MARKER,
    MAX_ERROR_CHARS,
    MAX_RATE_LIMIT_DEFERRALS,
    AssessmentFailure,
    AssessmentProcessor,
    ModelJobSpec,
    _JobBlocked,
    _JobFailed,
    _JobRateLimited,
    assessment_configuration,
    assessment_rate_limit_delay,
    primary_member_scan,
    sanitize_error,
    target_context,
)
from .validation import build_validation_prompt, check_validation_output
from .verification import (
    agreement,
    level_comparison,
    level_instructions,
    parse_level,
    report_section,
    split_level_fields,
    summarize,
    verification_schema,
)

LOGGER = logging.getLogger("open_kritt_engine.assessments.verification")

VERIFICATION_STAGE = "verification"
# Workspace id ranges (``jobs/metadata-<id>``) next to the assessment ones (1.5e9 jobs, 1.9e9 evidence).
VERIFICATION_JOB_WORKSPACE_OFFSET = 1_600_000_000
# The per-run source tree the jobs' runners mount read-only (shared workspace mode).
VERIFICATION_SOURCE_WORKSPACE_OFFSET = 1_700_000_000
VERIFICATION_EVIDENCE_WORKSPACE_OFFSET = 1_800_000_000
# Width of each per-run workspace id range (run ids stay far below it).
VERIFICATION_RUN_WORKSPACE_SPAN = 100_000_000
SHARED_WORKSPACE_SETTING = "ENGINE_VERIFICATION_SHARED_WORKSPACE"
_TRUE_VALUES = {"1", "true", "yes", "on"}
# Migration 046 keeps the section when a report is replaced; the repair pass covers reports
# written while the row had none (for example a report cleared and rebuilt). It is a safety net,
# driven from the runs table (only assessments that have a run are looked at).
REPORT_REPAIR_INTERVAL_SECONDS = 30.0
# Credential-lock contention (many Claude jobs preparing credentials at once) is transient: the
# job goes back to the queue after a short, per-job staggered delay, a bounded number of times,
# without counting as an attempt. Counted per engine process (a restart starts the count again).
MAX_CREDENTIAL_BUSY_DEFERRALS = 5
CREDENTIAL_BUSY_DELAY_SECONDS = 10.0
CREDENTIAL_BUSY_SPREAD_SECONDS = 10


def shared_workspace_enabled(data_dir: str | None = None) -> bool:
    """Whether verification jobs read one read-only source tree per run instead of a copy each (default off)."""

    raw = runtime_value(SHARED_WORKSPACE_SETTING, "false", data_dir=data_dir or None)
    return str(raw or "").strip().lower() in _TRUE_VALUES


def source_workspace_ids(workspace_ids: set[int]) -> set[int]:
    """The source-tree workspace ids of the runs whose evidence workspace ids are listed (cleanup retention)."""

    return {
        VERIFICATION_SOURCE_WORKSPACE_OFFSET + (int(workspace_id) - VERIFICATION_EVIDENCE_WORKSPACE_OFFSET)
        for workspace_id in workspace_ids
        if VERIFICATION_EVIDENCE_WORKSPACE_OFFSET
        <= int(workspace_id)
        < VERIFICATION_EVIDENCE_WORKSPACE_OFFSET + VERIFICATION_RUN_WORKSPACE_SPAN
    }


def credential_busy_delay(deferrals: int, job_id: int) -> float:
    """Seconds before a job that met a busy credential lock is tried again (grows, and is spread by job)."""

    return CREDENTIAL_BUSY_DELAY_SECONDS * max(1, int(deferrals)) + float(int(job_id) % CREDENTIAL_BUSY_SPREAD_SECONDS)


# Refusals that are not phrased as "I can't help": Claude Code's usage-policy answer and
# similar provider wording. Only matched in the model's final answer or the harness error.
_POLICY_REFUSAL_RE = re.compile(
    r"(?:violates?|violating)\s+(?:our|the|anthropic's)\s+usage\s+polic(?:y|ies)"
    r"|unable\s+to\s+respond\s+to\s+this\s+request"
    r"|(?:cannot|can't|won't)\s+(?:help|assist)\s+with\s+(?:this|that)"
    r"|\bI(?:'m|\s+am)\s+(?:not\s+able|unable)\s+to\s+(?:help|assist|comply|provide|continue)",
    re.I,
)


def _output_text(output: Any) -> str:
    if output is None:
        return ""
    if isinstance(output, str):
        return output
    stdout = getattr(output, "stdout", None)
    return stdout if isinstance(stdout, str) else ""


def _final_answer_text(text: str) -> str:
    """The model's final answer: the ``result`` of a Claude result event, else the text when it is not JSON."""

    final = ""
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate.startswith("{") or '"result"' not in candidate:
            continue
        try:
            event = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("type") == "result" and isinstance(event.get("result"), str):
            final = event["result"]
    if final:
        return final
    stripped = text.strip()
    return "" if stripped.startswith("{") or "\n{" in stripped else stripped


def refusal_signal(output: Any, *, harness: str, message: str = "") -> str | None:
    """Why a harness answer is a model refusal, or ``None``.

    Structured signals (Claude ``stop_reason: refusal``, refusal content blocks) come from
    the job audit summary. Refusal wording counts only in the model's final answer when it
    is not JSON, or in the harness error message, never in tool output it read.
    """

    try:
        summary = summarize_harness_result_output(output, harness=harness)
    except Exception:  # noqa: BLE001 - a summary failure falls through to the text checks
        summary = {}
    if summary.get("refusal_detected"):
        return str(summary.get("refusal_signal") or "refusal")
    for text in (_final_answer_text(_output_text(output)), str(message or "")):
        head = text[:4000]
        if head and "{" not in head[:200] and (_REFUSAL_TEXT_RE.search(head) or _POLICY_REFUSAL_RE.search(head)):
            return "text_pattern"
    return None


class RefusalGuard:
    """A harness whose model refusals surface as the provider's cyber-safety block.

    The model-job machinery then raises ``_JobBlocked`` on the first refusal (verification
    jobs allow no cyber-safety retries), so a refused request is sent exactly once.
    """

    def __init__(self, harness: Any, harness_name: str):
        self._harness = harness
        self._harness_name = harness_name

    def __getattr__(self, name: str) -> Any:
        return getattr(self._harness, name)

    def _blocked(self, signal: str, output: Any, usage: Any = None) -> HarnessError:
        return HarnessError(
            f"the model refused the verification request ({signal})",
            output=output,
            code="cyber_safety_blocked",
            retryable=False,
            harness=self._harness_name,
            usage=usage,
        )

    def run(self, **arguments: Any) -> Any:
        try:
            result = self._harness.run(**arguments)
        except HarnessError as exc:
            if exc.code != "cyber_safety_blocked":
                signal = refusal_signal(exc.output, harness=self._harness_name, message=str(exc))
                if signal is not None:
                    raise self._blocked(signal, exc.output, getattr(exc, "usage", None)) from exc
            raise
        output = getattr(result, "output", None)
        payload = getattr(result, "payload", None)
        summary_signal = refusal_signal(output, harness=self._harness_name)
        if summary_signal is not None and (summary_signal != "text_pattern" or not isinstance(payload, dict)):
            raise self._blocked(summary_signal, output, getattr(result, "usage", None))
        return result


def refusal_guarded(harness_for_selection: Callable[[Any], Any]) -> Callable[[Any], Any]:
    def harness_for(selection: Any) -> Any:
        return RefusalGuard(harness_for_selection(selection), str(getattr(selection, "harness", "") or ""))

    return harness_for


class _VerificationModelRunner(AssessmentProcessor):
    """The processor's model-job machinery with verification workspaces and no refusal retries."""

    job_workspace_offset = VERIFICATION_JOB_WORKSPACE_OFFSET

    def __init__(self, *, prepare_shared_workspace: Callable[..., Any] = prepare_shared_tree_job_workspace, **kwargs):
        super().__init__(**kwargs)
        self.prepare_shared_workspace = prepare_shared_workspace

    def cyber_safety_retry_count(self) -> int:
        # A refused verification request is never sent again.
        return 0

    def _prepare_model_job_workspace(self, job: dict[str, Any], **arguments: Any):
        """A private home over the run's read-only source tree when there is one, else the usual copy."""

        shared = job.get("shared_workspace")
        if (
            not isinstance(shared, SharedWorkspaceTree)
            or arguments.get("use_snapshot_image")
            or not os.path.isdir(shared.repo_dir)
        ):
            return super()._prepare_model_job_workspace(job, **arguments)
        return self.prepare_shared_workspace(
            data_dir=arguments["data_dir"],
            metadata_id=arguments["metadata_id"],
            shared_tree=shared,
            scan_id=(arguments.get("scan") or {}).get("id"),
            agent_skills=arguments.get("agent_skills"),
            harness_name=arguments.get("harness_name"),
            model_provider=arguments.get("model_provider"),
            account_requirement=arguments.get("account_requirement"),
        )


def selection_problem(run: dict[str, Any]) -> str | None:
    """Why the run's model selection must not be used (fail closed), or ``None``."""

    for key in ("model", "model_provider", "harness"):
        if not str(run.get(key) or "").strip():
            return f"the verification run has no {key}"
    program = run.get("access_program")
    if program is None or (isinstance(program, str) and not program.strip()):
        return None
    if run.get("model_provider") != "codex" or str(run.get("harness") or "") not in ("codex", "codex-cli"):
        return (
            f"access program {str(program)[:40]!r} applies only to the Codex provider and harness; "
            "the run will not use another program or standard access"
        )
    if normalize_access_program(program) is None:
        return f"unknown access program {str(program)[:40]!r}; the run will not use another program or standard access"
    return None


def level_definitions(assessment_store, conn, assessment: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """The level definitions the assessment's severity ranker applies, and where they came from.

    The ranker is resolved as the ranking stage resolves it (configured ranker, else the one earlier
    ranking batches used, else the default); without ranker text the neutral ranker's default
    definitions apply, as they do for the primary ranking.
    """

    ranker = None
    source = "ranker"
    try:
        # Only ``self.store`` is read by the resolution.
        ranker = AssessmentProcessor._resolve_ranker(
            SimpleNamespace(store=assessment_store), conn, assessment, assessment_configuration(assessment)
        )
    except Exception as exc:  # noqa: BLE001 - the level falls back to the default definitions
        source = f"default (ranker unavailable: {type(exc).__name__})"
    text = str((ranker or {}).get("content") or "").strip()
    if not text:
        text = DEFAULT_NEUTRAL_LEVEL_DEFINITIONS
        if source == "ranker":
            source = "default"
    used = source == "ranker"
    info = {
        "source": source,
        "ranker_id": (ranker or {}).get("id") if used else None,
        "ranker_name": (ranker or {}).get("name") if used else None,
        "scoring": (ranker or {}).get("scoring") if used else None,
    }
    return text, info


def selection_record(assessment: dict[str, Any], run: dict[str, Any]) -> dict[str, Any]:
    """The assessment as the model-job machinery reads it, with the run's model and access program only."""

    program = run.get("access_program")
    return {
        **assessment,
        "model": run["model"],
        "model_provider": run["model_provider"],
        "harness": run["harness"],
        "thinking_effort": run.get("thinking_effort") or "",
        # Only the run's program: never the assessment's own.
        "configuration": {CONFIGURATION_KEY: program} if program else {},
    }


class VerificationProcessor:
    def __init__(
        self,
        *,
        store,
        assessment_store,
        config,
        catalog: AsvsCatalog | None = None,
        prepare_workspace: Callable[..., Any] = prepare_dependency_workspace,
        prepare_shared_workspace: Callable[..., Any] = prepare_shared_tree_job_workspace,
        engine_started_at: datetime | None = None,
        clock: Callable[[], datetime] | None = None,
        audit_enabled: bool = True,
    ):
        self.store = store
        self.assessment_store = assessment_store
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.engine_started_at = engine_started_at or self.clock()
        self.runner = _VerificationModelRunner(
            store=store,
            config=config,
            catalog=catalog,
            prepare_workspace=prepare_workspace,
            prepare_shared_workspace=prepare_shared_workspace,
            engine_started_at=self.engine_started_at,
            clock=self.clock,
            audit_enabled=audit_enabled,
        )
        self.prepare_workspace = prepare_workspace
        self.config = config
        self._evidence: dict[int, EvidenceRoot] = {}
        self._evidence_lock = threading.Lock()
        # run id -> the run's read-only source tree (shared workspace mode)
        self._sources: dict[int, SharedWorkspaceTree] = {}
        self._source_lock = threading.Lock()
        self._last_repair: float | None = None
        # run id -> (level definitions, rubric): the ranker is resolved once per run, not per job.
        self._level_definitions: dict[int, tuple[str, dict[str, Any]]] = {}
        self._level_definitions_lock = threading.Lock()
        # job id -> credential-busy deferrals in this process (see MAX_CREDENTIAL_BUSY_DEFERRALS)
        self._credential_busy: dict[int, int] = {}
        self._credential_busy_lock = threading.Lock()

    @property
    def data_dir(self) -> str:
        return self.runner.data_dir

    @property
    def catalog(self) -> AsvsCatalog:
        return self.runner.catalog

    # -- entry point ------------------------------------------------------------

    def process_once(self, harness_for_selection: Callable[[Any], Any]) -> bool:
        """Run at most one verification job. Returns ``True`` when work was done."""

        finished: list[int] = []
        with self.store.connect() as conn:
            requeued = self.store.requeue_orphaned_jobs(conn, started_before=self.engine_started_at)
            if requeued:
                LOGGER.info("requeued %s verification job(s) interrupted by an engine restart", requeued)
            for run_id in self.store.idle_active_runs(conn):
                if self._finish_run(conn, run_id, status="completed"):
                    finished.append(run_id)
            job = self.store.claim_job(conn, now=self.clock())
            if job is not None:
                self.store.mark_run_running(conn, int(job["run_id"]))
            conn.commit()
        for run_id in finished:
            self._release_evidence(run_id)
        self._repair_report_sections()
        if job is None:
            return bool(finished)
        self._execute(job, harness_for_selection)
        return True

    # -- one job ----------------------------------------------------------------

    def _execute(self, job: dict[str, Any], harness_for_selection) -> None:
        """Run one claimed job; whatever fails, the row never stays ``running`` until a restart."""

        try:
            self._execute_job(job, harness_for_selection)
        except Exception as exc:  # noqa: BLE001 - one job must never take down the worker
            LOGGER.warning("verification job %s (run %s) failed: %s", job["id"], job["run_id"], type(exc).__name__)
            try:
                self._terminal(
                    job, status="failed", error=sanitize_error(f"verification job failed: {type(exc).__name__}")
                )
            except Exception as store_exc:  # noqa: BLE001 - the restart requeue is the last resort
                LOGGER.warning(
                    "verification job %s could not be marked failed: %s", job["id"], type(store_exc).__name__
                )

    def _execute_job(self, job: dict[str, Any], harness_for_selection) -> None:
        job_id = int(job["id"])
        run_id = int(job["run_id"])
        assessment_id = int(job["assessment_id"])
        with self.store.connect() as conn:
            run = self.store.load_run(conn, run_id)
            assessment = self.assessment_store.load_assessment(conn, assessment_id)
            record = self.store.load_finding(conn, assessment_id, int(job["finding_id"]))
            scans = (
                self.assessment_store.load_member_scans(conn, list(assessment.get("scan_ids") or []))
                if assessment
                else []
            )
            definitions, rubric = self._run_level_definitions(conn, run_id, assessment) if assessment else ("", {})
        if run is None or assessment is None:
            return  # deleted meanwhile (the rows cascade)
        if run["status"] not in ("pending", "running"):
            # Stopped between the claim and now: the job waits for a resume, nothing was sent.
            self._update(job_id, status="pending", started_at=None)
            return
        if record is None:
            self._terminal(job, status="skipped", error="the finding no longer exists")
            return
        problem = selection_problem(run)
        if problem is not None:
            self._fail_run(job, f"Verification run not started: {problem}.")
            return
        if not scans:
            self._fail_run(job, "member scans no longer exist")
            return

        evidence_root = self.evidence_root(run, scans)
        shared_workspace = self.shared_workspace(run, scans)
        config = assessment_configuration(assessment)
        known = self.runner.known_cwe_ids()

        def check(payload: Any, final: bool) -> dict[str, Any]:
            # The validation part is checked strictly, as for a validation job; the level never fails it.
            validation_part, level_fields = split_level_fields(payload)
            output = check_validation_output(
                validation_part,
                record=record,
                catalog=self.catalog,
                known_cwe_ids=known,
                evidence_root=evidence_root,
                final_attempt=final,
            )
            return {**output, "second_level": parse_level(level_fields, output.get("verdict"))}

        spec = ModelJobSpec(
            prompt=build_validation_prompt(
                target_context=target_context(assessment),
                record=record,
                catalog=self.catalog,
                asvs_level=int(assessment.get("asvs_level") or 2),
                deployment_context=config["deployment_context"],
                attacker_model=config["attacker_model"],
            )
            + level_instructions(definitions),
            schema=verification_schema(),
            check=check,
            apply=lambda conn, output: None,
        )
        job_view = {
            "id": job_id,
            "assessment_id": assessment_id,
            "stage": VERIFICATION_STAGE,
            "kind": "model",
            "target_key": f"run-{run_id}:finding-{int(job['finding_id'])}",
            "attempts": job.get("attempts") or 0,
            "rate_limit_deferrals": job.get("rate_limit_deferrals") or 0,
            "shared_workspace": shared_workspace,
        }
        try:
            outcome = self.runner._run_model_job(
                selection_record(assessment, run),
                job_view,
                spec,
                refusal_guarded(harness_for_selection),
                primary_member_scan(scans),
            )
        except _JobBlocked as exc:
            self._refused(job, exc)
            return
        except _JobFailed as exc:
            self._terminal(job, status="failed", error=sanitize_error(exc), attempts=1)
            return
        except _JobRateLimited as exc:
            self._defer(job, exc)
            return
        except AssessmentFailure as exc:
            # Systemic (authentication, unverified access program, model unavailable, account switched off).
            self._fail_run(job, sanitize_error(exc))
            return
        except ClaudeCredentialBusy as exc:
            # Nothing was sent: another job was updating the shared Claude credentials.
            self._credential_busy_retry(job, exc)
            return
        except Exception as exc:  # noqa: BLE001 - one job must never take down the worker
            LOGGER.warning("verification job %s (run %s) failed: %s", job_id, run_id, type(exc).__name__)
            self._terminal(job, status="failed", error=sanitize_error(f"verification job failed: {type(exc).__name__}"))
            return

        self._forget_credential_busy(job_id)
        output = dict(outcome.output)
        output["evidence_available"] = evidence_root.available
        verdict = output.get("verdict")
        level = output.pop("second_level", None) or parse_level({}, verdict)
        output["level_rubric"] = rubric
        level_agreement, level_delta = level_comparison(job.get("original_impact_level"), level["second_impact_level"])
        fields = {
            "verdict": verdict,
            "agreement": agreement(job.get("original_verdict"), verdict),
            "second_impact_level": level["second_impact_level"],
            "level_rationale": level["level_rationale"],
            "level_issue": level["level_issue"],
            "level_agreement": level_agreement,
            "level_delta": level_delta,
            "validation": output,
            "raw_token_usage": outcome.usage,
            "run_time_ms": outcome.run_time_ms,
            "error": " | ".join(outcome.errors)[:MAX_ERROR_CHARS] or None,
        }
        try:
            self._terminal(job, status="completed", attempts=outcome.attempts, **fields)
        except Exception as exc:  # noqa: BLE001 - keep the paid-for answer: store the row alone
            LOGGER.warning("verification job %s: storing the result failed (%s); retrying", job_id, type(exc).__name__)
            # The run itself is completed by the next pass (idle_active_runs) when this was its last job.
            self._update(
                job_id,
                status="completed",
                attempts=int(job.get("attempts") or 0) + int(outcome.attempts),
                finished_at=self.clock(),
                **fields,
            )

    def _run_level_definitions(self, conn, run_id: int, assessment: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        """The level definitions of the run, resolved on its first job and kept until the run is released.

        A fallback because the ranker could not be read is not kept: the next job tries again.
        """

        with self._level_definitions_lock:
            cached = self._level_definitions.get(run_id)
        if cached is not None:
            return cached
        definitions, rubric = level_definitions(self.assessment_store, conn, assessment)
        if not str(rubric.get("source") or "").startswith("default (ranker unavailable"):
            with self._level_definitions_lock:
                self._level_definitions.setdefault(run_id, (definitions, rubric))
        return definitions, rubric

    def _update(self, job_id: int, **fields: Any) -> None:
        with self.store.connect() as conn:
            self.store.update_job(conn, job_id, **fields)
            conn.commit()

    def _terminal(self, job: dict[str, Any], *, status: str, attempts: int = 0, **fields: Any) -> None:
        """Record a finished job and complete the run when it was the last open one."""

        run_id = int(job["run_id"])
        finished = False
        with self.store.connect() as conn:
            self.store.update_job(
                conn,
                int(job["id"]),
                status=status,
                attempts=int(job.get("attempts") or 0) + int(attempts),
                finished_at=self.clock(),
                **fields,
            )
            run = self.store.lock_run(conn, run_id)
            if run is not None:
                if run["status"] in ("pending", "running") and self.store.count_open_jobs(conn, run_id) == 0:
                    finished = self._finish_run(conn, run_id, status="completed")
                else:
                    self.store.store_summary(conn, run_id, summarize(self.store.load_jobs(conn, run_id)))
            conn.commit()
        if finished:
            self._release_evidence(run_id)
        else:
            self._release_if_idle(run_id)

    def _forget_credential_busy(self, job_id: int) -> None:
        with self._credential_busy_lock:
            self._credential_busy.pop(int(job_id), None)

    def _credential_busy_retry(self, job: dict[str, Any], exc: ClaudeCredentialBusy) -> None:
        """Requeue a job that met a busy Claude credential lock; give up after a few tries."""

        job_id = int(job["id"])
        with self._credential_busy_lock:
            deferrals = self._credential_busy.get(job_id, 0) + 1
            self._credential_busy[job_id] = deferrals
        if deferrals > MAX_CREDENTIAL_BUSY_DEFERRALS:
            self._forget_credential_busy(job_id)
            LOGGER.warning(
                "verification job %s (run %s): Claude credentials stayed busy after %s retries; giving up",
                job_id,
                job["run_id"],
                MAX_CREDENTIAL_BUSY_DEFERRALS,
            )
            self._terminal(
                job,
                status="failed",
                error=sanitize_error(
                    f"Claude credentials stayed busy after {MAX_CREDENTIAL_BUSY_DEFERRALS} retries: {exc}"
                ),
            )
            return
        delay = credential_busy_delay(deferrals, job_id)
        self._update(
            job_id,
            status="pending",
            started_at=None,
            error=sanitize_error(
                f"Claude credentials were busy; retry {deferrals} of {MAX_CREDENTIAL_BUSY_DEFERRALS} "
                f"in {delay:.0f}s: {exc}"
            ),
            available_at=self.clock() + timedelta(seconds=delay),
        )
        LOGGER.info(
            "verification job %s (run %s): Claude credentials busy; retry %s/%s in %.0fs",
            job_id,
            job["run_id"],
            deferrals,
            MAX_CREDENTIAL_BUSY_DEFERRALS,
            delay,
        )

    def _refused(self, job: dict[str, Any], exc: _JobBlocked) -> None:
        """The provider refused: record it, never resend it, and stop the run for review."""

        run_id = int(job["run_id"])
        message = sanitize_error(exc)
        if CYBER_SAFETY_BLOCK_MARKER not in message:
            message = sanitize_error(f"{message} {CYBER_SAFETY_BLOCK_MARKER}.")
        with self.store.connect() as conn:
            self.store.update_job(
                conn,
                int(job["id"]),
                status="refused",
                error=message,
                attempts=int(job.get("attempts") or 0) + 1,
                finished_at=self.clock(),
            )
            self.store.lock_run(conn, run_id)
            if self.store.count_open_jobs(conn, run_id) == 0:
                self._finish_run(conn, run_id, status="completed")
            else:
                self._finish_run(
                    conn,
                    run_id,
                    status="stopped",
                    error=(
                        "Stopped for review: the model provider refused a verification request under its "
                        "cybersecurity safety policy. The refused finding is not sent again; resume the run to "
                        "verify the remaining findings."
                    ),
                )
            conn.commit()
        self._release_if_idle(run_id)
        LOGGER.warning("verification job %s (run %s) was refused by the provider; run stopped", job["id"], run_id)

    def _fail_run(self, job: dict[str, Any], message: str) -> None:
        run_id = int(job["run_id"])
        with self.store.connect() as conn:
            self.store.update_job(
                conn,
                int(job["id"]),
                status="failed",
                error=sanitize_error(message),
                finished_at=self.clock(),
            )
            self.store.lock_run(conn, run_id)
            self._finish_run(conn, run_id, status="failed", error=sanitize_error(message))
            conn.commit()
        self._release_if_idle(run_id)
        LOGGER.warning("verification run %s failed (job %s)", run_id, job["id"])

    def _defer(self, job: dict[str, Any], exc: _JobRateLimited) -> None:
        """Rate limits and account waits: the assessment processor's policy, scoped to this run."""

        job_id = int(job["id"])
        run_id = int(job["run_id"])
        catalog_pending = exc.limit_kind in PRECONDITION_PENDING_FAILURES
        if not catalog_pending:
            report_throttle(exc.limit_kind, source="assessment")
        if exc.limit_kind not in CAPACITY_RATE_LIMIT_FAILURES:
            mark_provider_account_rate_limited(exc.provider, exc.account_home)
        now = self.clock()
        if exc.reroute:
            # Another eligible account of the same provider, model and access program takes it.
            self._update(
                job_id,
                status="pending",
                error=sanitize_error(f"account unavailable; continuing on another eligible account: {exc}"),
                available_at=now + timedelta(seconds=ACCOUNT_REROUTE_DELAY_SECONDS),
            )
            return
        if exc.wait_exceeded:
            wait = exc.wait_message or "Waiting for an eligible account."
            with self.store.connect() as conn:
                self.store.update_job(
                    conn, job_id, status="pending", error=sanitize_error(f"{wait} Run paused: {exc}"), available_at=now
                )
                self.store.lock_run(conn, run_id)
                self._finish_run(
                    conn,
                    run_id,
                    status="stopped",
                    error=sanitize_error(
                        f"Paused: {wait} No eligible account became available within "
                        "ENGINE_ACCOUNT_WAIT_MAX_SECONDS. Enable or add an account with the selected model and "
                        "access program (or wait for its usage to reset), then resume the run."
                    ),
                )
                conn.commit()
            reset_account_wait(exc.account_provider, exc.account_requirement)
            self._release_if_idle(run_id)
            LOGGER.warning("verification run %s paused: no eligible account", run_id)
            return
        deferrals = int(job.get("rate_limit_deferrals") or 0) + 1
        delay = assessment_rate_limit_delay(deferrals, exc.retry_after_seconds, exc.limit_kind)
        available_at = now + timedelta(seconds=delay)
        if deferrals > MAX_RATE_LIMIT_DEFERRALS:
            self._terminal(
                job,
                status="failed",
                error=sanitize_error(f"rate limited {deferrals - 1} times; giving up: {exc}"),
                rate_limit_deferrals=deferrals,
            )
            return
        with self.store.connect() as conn:
            self.store.update_job(
                conn,
                job_id,
                status="pending",
                error=sanitize_error(
                    f"{exc.wait_message or 'Waiting for an eligible account.'} Retry scheduled: {exc}"
                    if exc.limit_kind == ACCOUNT_WAIT_KIND or exc.wait_message
                    else f"rate limited; retry scheduled: {exc}"
                ),
                rate_limit_deferrals=deferrals,
                available_at=available_at,
            )
            if exc.limit_kind in ACCOUNT_RATE_LIMIT_FAILURES or catalog_pending:
                self.store.delay_pending_jobs(conn, run_id, until=available_at, exclude_job_id=job_id)
            conn.commit()
        LOGGER.warning(
            "verification job %s (run %s) was rate limited (%s); deferred %.0fs", job_id, run_id, exc.limit_kind, delay
        )

    # -- runs and report -----------------------------------------------------------

    def _finish_run(self, conn, run_id: int, *, status: str, error: str | None = None) -> bool:
        """Finish an active run (caller holds the run row lock or accepts a no-op) and refresh the report."""

        run = self.store.load_run(conn, run_id)
        if run is None or run["status"] not in ("pending", "running"):
            return False
        summary = summarize(self.store.load_jobs(conn, run_id))
        if not self.store.finish_run(conn, run_id, status=status, summary=summary, error=error):
            return False
        self._store_report_section(conn, int(run["assessment_id"]))
        LOGGER.info("verification run %s %s", run_id, status)
        return True

    def _store_report_section(self, conn, assessment_id: int, *, only_if_missing: bool = False) -> None:
        runs = self.store.load_runs(conn, assessment_id)
        rows = self.store.load_assessment_jobs(conn, assessment_id)
        # Fixed-width UTC so stored sections compare by time (an older one never replaces a newer one).
        generated_at = self.clock().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        self.store.store_report_section(
            conn, assessment_id, report_section(runs, rows, generated_at=generated_at), only_if_missing=only_if_missing
        )

    def _repair_report_sections(self) -> None:
        """Re-add ``report.verifications`` to reports regenerated since (for example by a refresh)."""

        now = time.monotonic()
        if self._last_repair is not None and now - self._last_repair < REPORT_REPAIR_INTERVAL_SECONDS:
            return
        self._last_repair = now
        with self.store.connect() as conn:
            for assessment_id in self.store.assessments_missing_report_section(conn):
                self._store_report_section(conn, assessment_id, only_if_missing=True)
            conn.commit()

    # -- evidence workspace -----------------------------------------------------------

    def evidence_root(self, run: dict[str, Any], scans: list[dict[str, Any]]) -> EvidenceRoot:
        """Engine-side pristine checkout for evidence checks, one per run (never given to a runner)."""

        run_id = int(run["id"])
        with self._evidence_lock:
            cached = self._evidence.get(run_id)
            if cached is not None and cached.available and os.path.isdir(str(cached.root)):
                return cached
            workspace_id = VERIFICATION_EVIDENCE_WORKSPACE_OFFSET + run_id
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
            except Exception as exc:  # noqa: BLE001 - unavailable evidence fails closed in the checks
                LOGGER.warning("verification run %s evidence workspace unavailable: %s", run_id, type(exc).__name__)
                root = EvidenceRoot(
                    None, unavailable_reason=f"evidence workspace could not be prepared ({type(exc).__name__})"
                )
            if root.available:
                self._evidence[run_id] = root
            return root

    def shared_workspace(self, run: dict[str, Any], scans: list[dict[str, Any]]) -> SharedWorkspaceTree | None:
        """The run's source tree that its jobs' runners mount read-only, or ``None`` (each job copies).

        Prepared once per run (and again when it is missing, for example after a restart or a
        resume), exactly as a job's own copy is prepared, so the jobs see the same files at the
        same paths. ``None`` when the setting is off, in image workspace mode (no copies to
        save) or when it cannot be prepared: the jobs then fall back to their own copy.
        """

        data_dir = self.data_dir or None
        if not data_dir or not shared_workspace_enabled(data_dir) or image_workspace_enabled(data_dir=data_dir):
            return None
        run_id = int(run["id"])
        with self._source_lock:
            cached = self._sources.get(run_id)
            if cached is not None and os.path.isdir(cached.repo_dir):
                return cached
            self._sources.pop(run_id, None)
            workspace_id = VERIFICATION_SOURCE_WORKSPACE_OFFSET + run_id
            started = time.perf_counter()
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
                tree = shared_workspace_tree(prepared, workspace_id)
            except Exception as exc:  # noqa: BLE001 - the jobs fall back to their own copy
                LOGGER.warning(
                    "verification run %s shared read-only workspace unavailable (%s); jobs copy the repository",
                    run_id,
                    type(exc).__name__,
                )
                cleanup_job_workspace(self.data_dir, workspace_id)
                return None
            self._sources[run_id] = tree
            LOGGER.info(
                "verification run %s: shared read-only workspace metadata-%s ready in %sms",
                run_id,
                workspace_id,
                int((time.perf_counter() - started) * 1000),
            )
            return tree

    def _release_if_idle(self, run_id: int) -> None:
        """Drop the evidence workspace of a run that is no longer active once none of its jobs is running."""

        with self.store.connect() as conn:
            run = self.store.load_run(conn, run_id)
            running = self.store.count_running_jobs(conn, run_id) if run is not None else 0
        if run is None or (run["status"] not in ("pending", "running") and running == 0):
            self._release_evidence(run_id)

    def _release_evidence(self, run_id: int) -> None:
        """Drop the run's evidence workspace and its shared read-only source tree."""

        with self._evidence_lock:
            self._evidence.pop(run_id, None)
        with self._level_definitions_lock:
            self._level_definitions.pop(run_id, None)
        if self.data_dir:
            cleanup_job_workspace(self.data_dir, VERIFICATION_EVIDENCE_WORKSPACE_OFFSET + run_id)
        # Under the source lock: a tree being built for a resumed run is removed only once
        # complete, and the next job of that run then finds it missing and builds it again.
        with self._source_lock:
            self._sources.pop(run_id, None)
            if self.data_dir:
                cleanup_job_workspace(self.data_dir, VERIFICATION_SOURCE_WORKSPACE_OFFSET + run_id)
