"""In-memory doubles for the security assessment processor tests.

``InMemoryAssessmentStore`` implements the ``PostgresAssessmentStore`` methods
the processor uses, with the same semantics (plan rows, unique job keys,
serial claims, orphan requeue). ``FakeHarness`` returns scripted payloads per
stage and records every prompt it receives.
"""

from __future__ import annotations

import copy
import itertools
import os
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any


class FakeConn:
    def __init__(self):
        self.commits = 0

    def commit(self):
        self.commits += 1


def _in_round(job, refresh_round):
    if refresh_round is None:
        return True
    target = job.get("target") if isinstance(job.get("target"), dict) else {}
    return str(target.get("refresh")) == str(int(refresh_round))


class InMemoryAssessmentStore:
    def __init__(self):
        self.assessments: dict[int, dict[str, Any]] = {}
        self.scans: dict[int, dict[str, Any]] = {}
        self.vulnerabilities: dict[int, list[dict[str, Any]]] = {}
        self.step_answers: dict[int, list[Any]] = {}
        self.tool_runs: list[dict[str, Any]] = []
        self.findings: list[dict[str, Any]] = []
        self.jobs: list[dict[str, Any]] = []
        self.requirements: dict[int, list[dict[str, Any]]] = {}
        self.rankers: list[dict[str, Any]] = []
        # Analysis-completeness inputs: step units that never completed, per scan, and workflow names.
        self.analysis_gaps: dict[int, list[dict[str, Any]]] = {}
        self.workflow_names: dict[int, str] = {}
        self._ids = itertools.count(1)
        self.connections = 0

    @contextmanager
    def connect(self):
        self.connections += 1
        yield FakeConn()

    # assessments
    def add_assessment(self, **fields: Any) -> dict[str, Any]:
        assessment_id = fields.pop("id", None) or next(self._ids)
        row = {
            "id": assessment_id,
            "name": "assessment",
            "repo_full": "example/app",
            "commit_sha": "abc123",
            "status": "pending",
            "stage": "collect",
            "scan_ids": [],
            "asvs_level": 1,
            "configuration": {},
            "model": "model-x",
            "model_provider": "provider-x",
            "harness": "codex",
            "thinking_effort": "medium",
            "error": None,
            "report": None,
            "report_markdown": None,
            "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
            "started_at": None,
            "completed_at": None,
        }
        row.update(fields)
        self.assessments[assessment_id] = row
        return row

    def next_assessment_ids(self, conn, *, exclude, limit=10):
        return [
            row["id"]
            for row in self.assessments.values()
            if row["status"] in ("pending", "running") and row["id"] not in exclude
        ][:limit]

    def load_assessment(self, conn, assessment_id):
        row = self.assessments.get(assessment_id)
        return copy.deepcopy(row) if row else None

    lock_assessment = load_assessment

    def mark_running(self, conn, assessment_id):
        row = self.assessments[assessment_id]
        row.update(status="running", error=None)
        row["started_at"] = row["started_at"] or datetime.now(timezone.utc)

    def set_stage(self, conn, assessment_id, stage):
        self.assessments[assessment_id]["stage"] = stage

    def touch(self, conn, assessment_id):
        pass

    def set_configuration_value(self, conn, assessment_id, key, value):
        configuration = dict(self.assessments[assessment_id].get("configuration") or {})
        configuration[key] = copy.deepcopy(value)
        self.assessments[assessment_id]["configuration"] = configuration

    def fail_assessment(self, conn, assessment_id, error):
        row = self.assessments[assessment_id]
        if row["status"] in ("pending", "running"):
            row.update(status="failed", error=error)

    def pause_assessment(self, conn, assessment_id, reason):
        row = self.assessments[assessment_id]
        if row["status"] in ("pending", "running"):
            row.update(status="stopped", error=reason)

    def store_report(self, conn, assessment_id, report, markdown):
        self.assessments[assessment_id].update(report=report, report_markdown=markdown)

    def complete_assessment(self, conn, assessment_id):
        row = self.assessments[assessment_id]
        if row["status"] == "running":
            row.update(status="completed", stage="completed", completed_at=datetime.now(timezone.utc))
            if isinstance(row.get("report"), dict) and isinstance(row["report"].get("assessment"), dict):
                report = copy.deepcopy(row["report"])
                report["assessment"].update(status="completed", completed_at=row["completed_at"].isoformat())
                row["report"] = report

    def load_severity_ranker(self, conn, ranker_id):
        if ranker_id is not None:
            return next((dict(row) for row in self.rankers if row["id"] == ranker_id), None)
        neutral = [row for row in self.rankers if "neutral" in row["name"].lower()]
        neutral.sort(key=lambda row: (row.get("scoring") != "cvss4_evidence", row["id"]))
        return dict(neutral[0]) if neutral else None

    # member scans
    def load_member_scans(self, conn, scan_ids):
        return [copy.deepcopy(self.scans[item]) for item in sorted(scan_ids) if item in self.scans]

    def load_member_vulnerabilities(self, conn, scan_id):
        return copy.deepcopy(self.vulnerabilities.get(scan_id, []))

    def iter_step_answers(self, conn, scan_id):
        yield from copy.deepcopy(self.step_answers.get(scan_id, []))

    def iter_member_finding_answers(self, conn, scan_id):
        for row in self.vulnerabilities.get(scan_id, []):
            yield copy.deepcopy(row.get("json_answer"))

    def load_member_analysis_gaps(self, conn, scan_id, *, limit=1000):
        return copy.deepcopy(self.analysis_gaps.get(scan_id, []))[:limit]

    def load_workflow_names(self, conn, workflow_ids):
        return {int(item): self.workflow_names[int(item)] for item in workflow_ids if int(item) in self.workflow_names}

    # tool runs
    def load_tool_runs(self, conn, assessment_id, *, with_raw=False):
        out = []
        for run in self.tool_runs:
            if run["assessment_id"] != assessment_id:
                continue
            item = copy.deepcopy(run)
            if not with_raw:
                item.pop("raw", None)
            out.append(item)
        return out

    def update_tool_run(self, conn, run_id, *, status, error, finding_count, summary):
        run = next(run for run in self.tool_runs if run["id"] == run_id)
        run.update(status=status, error=error, finding_count=finding_count, summary=copy.deepcopy(summary))

    # findings
    def load_findings(self, conn, assessment_id):
        return [copy.deepcopy(row) for row in self.findings if row["assessment_id"] == assessment_id]

    def delete_findings(self, conn, assessment_id, *, source_kind):
        self.findings = [
            row
            for row in self.findings
            if not (row["assessment_id"] == assessment_id and row["source_kind"] == source_kind)
        ]

    def insert_findings(self, conn, assessment_id, records):
        ids = []
        for record in records:
            row = {
                "id": next(self._ids),
                "assessment_id": assessment_id,
                "source_scan_id": None,
                "source_vulnerability_id": None,
                "source_workflow_id": None,
                "source_workflow_name": None,
                "source_tool_run_id": None,
                "cluster_id": None,
                "is_canonical": None,
                "canonical_id": None,
                "dedupe_method": None,
                "dedupe_reason": None,
                "dedupe_details": None,
                "validation_verdict": None,
                "validation": None,
                "impact_level": None,
                "rank": None,
                "severity": None,
                **copy.deepcopy({key: value for key, value in record.items() if key != "notes"}),
            }
            self.findings.append(row)
            ids.append(row["id"])
        return ids

    def update_finding(self, conn, finding_id, **fields):
        row = next(row for row in self.findings if row["id"] == finding_id)
        row.update(copy.deepcopy(fields))

    # jobs
    def plan_exists(self, conn, assessment_id, stage):
        return any(
            job["assessment_id"] == assessment_id and job["stage"] == stage and job["kind"] == "plan"
            for job in self.jobs
        )

    def insert_jobs(self, conn, assessment_id, stage, specs):
        for spec in specs:
            if any(
                job["assessment_id"] == assessment_id
                and job["stage"] == stage
                and job["target_key"] == spec["target_key"]
                for job in self.jobs
            ):
                continue
            self.jobs.append(
                {
                    "id": next(self._ids),
                    "assessment_id": assessment_id,
                    "stage": stage,
                    "target_key": spec["target_key"],
                    "kind": spec.get("kind", "model"),
                    "target": copy.deepcopy(spec.get("target") or {}),
                    "status": spec.get("status", "pending"),
                    "attempts": 0,
                    "available_at": datetime(2000, 1, 1, tzinfo=timezone.utc),
                    "rate_limit_deferrals": 0,
                    "prompt_sha256": None,
                    "prompt_filled": None,
                    "output_json": copy.deepcopy(spec.get("output_json")),
                    "error": spec.get("error"),
                    "raw_token_usage": None,
                    "run_time_ms": None,
                    "model": None,
                    "harness": None,
                    "started_at": None,
                    "finished_at": None,
                }
            )

    def requeue_orphaned_jobs(self, conn, assessment_id, *, started_before):
        count = 0
        for job in self.jobs:
            if job["assessment_id"] == assessment_id and job["status"] == "running":
                if job["started_at"] is None or job["started_at"] < started_before:
                    job["status"] = "pending"
                    count += 1
        return count

    def delay_pending_model_jobs(self, conn, assessment_id, *, until, exclude_job_id=None):
        count = 0
        for job in self.jobs:
            if (
                job["assessment_id"] == assessment_id
                and job["status"] == "pending"
                and job["kind"] == "model"
                and job["available_at"] < until
                and job["id"] != exclude_job_id
            ):
                job["available_at"] = until
                count += 1
        return count

    def claim_job(self, conn, assessment_id, stage, *, now, serial, refresh_round=None):
        stage_jobs = [
            job
            for job in self.jobs
            if job["assessment_id"] == assessment_id
            and job["stage"] == stage
            and job["kind"] != "plan"
            and _in_round(job, refresh_round)
        ]
        if serial and any(job["status"] == "running" for job in stage_jobs):
            return None
        for job in stage_jobs:
            if job["status"] == "pending" and job["available_at"] <= now:
                job.update(status="running", started_at=now, error=None)
                return copy.deepcopy(job)
        return None

    def count_open_jobs(self, conn, assessment_id, stage, *, refresh_round=None):
        return sum(
            1
            for job in self.jobs
            if job["assessment_id"] == assessment_id
            and job["stage"] == stage
            and job["kind"] != "plan"
            and job["status"] in ("pending", "running")
            and _in_round(job, refresh_round)
        )

    def count_model_jobs(self, conn, assessment_id):
        return sum(1 for job in self.jobs if job["assessment_id"] == assessment_id and job["kind"] == "model")

    def load_jobs(self, conn, assessment_id, stage=None):
        return [
            copy.deepcopy(job)
            for job in self.jobs
            if job["assessment_id"] == assessment_id and (stage is None or job["stage"] == stage)
        ]

    def load_job_targets(self, conn, assessment_id, stage):
        return [
            {
                **{key: copy.deepcopy(job.get(key)) for key in ("id", "assessment_id", "stage", "target_key", "kind")},
                "target": copy.deepcopy(job.get("target")),
                "status": job["status"],
                "error": job.get("error"),
                "plan_output": copy.deepcopy(job.get("output_json")) if job["kind"] == "plan" else None,
            }
            for job in self.jobs
            if job["assessment_id"] == assessment_id and job["stage"] == stage
        ]

    def load_plan_rows(self, conn, assessment_id):
        return [
            {"id": job["id"], "stage": job["stage"], "output_json": copy.deepcopy(job.get("output_json"))}
            for job in self.jobs
            if job["assessment_id"] == assessment_id and job["kind"] == "plan"
        ]

    def count_ranked_findings(self, conn, assessment_id):
        return sum(1 for row in self.findings if row["assessment_id"] == assessment_id and row["rank"] is not None)

    def update_job(self, conn, job_id, **fields):
        job = next(job for job in self.jobs if job["id"] == job_id)
        job.update(copy.deepcopy(fields))

    def reset_failed_jobs(self, conn, assessment_id, stage):
        count = 0
        for job in self.jobs:
            if job["assessment_id"] == assessment_id and job["stage"] == stage and job["status"] == "failed":
                job["status"] = "pending"
                count += 1
        return count

    # requirements
    def replace_requirements(self, conn, assessment_id, rows):
        self.requirements[assessment_id] = copy.deepcopy(rows)

    def load_requirements(self, conn, assessment_id):
        return copy.deepcopy(self.requirements.get(assessment_id, []))


@dataclass
class FakeResult:
    payload: dict[str, Any]
    usage: dict[str, Any] | None = None
    codex_session_id: str | None = None
    output: Any = None


@dataclass
class FakeHarness:
    """Scripted harness: ``responders[stage]`` returns a payload, a list of payloads or raises."""

    responders: dict[str, Any] = field(default_factory=dict)
    calls: list[dict[str, Any]] = field(default_factory=list)

    def run(self, *, prompt, schema, repo_dir, model, thinking_effort, env, runner_image=None, **_):
        stage = stage_of(prompt)
        self.calls.append({"stage": stage, "prompt": prompt, "schema": schema, "repo_dir": repo_dir, "model": model})
        responder = self.responders.get(stage)
        if responder is None:
            raise AssertionError(f"no scripted response for stage {stage}")
        if callable(responder):
            value = responder(
                prompt=prompt, schema=schema, call_index=sum(1 for c in self.calls if c["stage"] == stage)
            )
        elif isinstance(responder, list):
            value = responder.pop(0)
        else:
            value = responder
        if isinstance(value, BaseException):
            raise value
        return FakeResult(payload=value, usage={"input_tokens": 10, "output_tokens": 5})


STAGE_MARKERS = (
    ("Findings JSON:", "dedupe"),
    ("Claim JSON:", "validation"),
    ("Claims JSON:", "validation"),
    ("Target findings JSON:", "ranking"),
    ("Sections JSON:", "applicability"),
    ("Requirements JSON:", "requirements"),
)


def stage_of(prompt: str) -> str:
    for marker, stage in STAGE_MARKERS:
        if marker in prompt:
            return stage
    return "unknown"


def fake_prepare_workspace(repo_dir: str):
    """``prepare_dependency_workspace`` double that serves ``repo_dir`` and records calls."""

    calls: list[dict[str, Any]] = []

    def prepare(**kwargs):
        calls.append(kwargs)
        root = os.path.join(kwargs["data_dir"], "jobs", f"metadata-{kwargs['metadata_id']}")
        os.makedirs(root, exist_ok=True)
        workspace = SimpleNamespace(
            root_dir=root,
            env={"HOME": root},
            provider_account_provider=None,
            provider_account_home=None,
            codex_source_home=None,
        )
        return SimpleNamespace(
            workspace=workspace,
            repo_dir=repo_dir,
            checked_out_commit="abc123",
            manifest={},
            layout="/workspace: repository",
            manifest_json="{}",
            source_repo_dir=None,
            runner_image=None,
        )

    prepare.calls = calls
    return prepare
