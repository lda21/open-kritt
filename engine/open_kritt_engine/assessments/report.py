"""Assessment report: JSON document plus Markdown rendering, and the assurance statement.

The assurance statement may say that the assessed requirements are fully
covered only when every applicable requirement at the selected level is
``pass`` or ``fail`` with verified evidence and none is ``not_tested``.
Otherwise it says that comprehensive assurance is NOT established and lists
why. Separately, the outcome says how many applicable requirements fail: the
application meets the level only when coverage is complete and none fails. It
never claims more than the consolidated statuses support.

The revision is the scanned commit. Local snapshots carry no commit: the report
uses the source commit the member scans declare in
``configuration.source_revision.commit`` (exported by the snapshot script; the
engine cannot verify it) together with the content digest the surface stage
computed. Local snapshots without a declared commit are reported as "revision
not recorded", and the assurance statement says the assessment is not tied to
an immutable revision.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from ..prompting import declared_source_revision
from ..repository import LOCAL_SNAPSHOT_REVISION
from .catalog import AsvsCatalog
from .completeness import apply_completeness_to_assurance, completeness_section, render_completeness_markdown
from .evidence import verified_count
from .normalize import bounded_text
from .requirements import NOT_TESTED_REASONS, REQUIREMENT_STATUSES

REPORT_VERSION = 1
IMPACT_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
NOT_TESTED_LABELS = {
    "needs_runtime": "Needs runtime verification",
    "needs_human": "Needs human verification",
    "not_assessed": "Not assessed",
    "insufficient_evidence": "Insufficient evidence",
    "evidence_unverifiable": "Evidence unverifiable",
    "requires_review": "Requires review",
}
STATIC_LIMITATIONS = (
    "Static analysis of one repository revision; the running system, its deployment and operational processes "
    "were not tested.",
    "Findings and requirement decisions come from automated analysis with deterministic evidence checks; a pass "
    "means verified evidence of the control was found, not that the control is free of defects.",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _has_verified_evidence(row: dict[str, Any]) -> bool:
    return verified_count(row.get("evidence") or []) > 0


def static_only_decisions(requirements: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Pass or not-applicable decisions resting on static analysis for requirements that need runtime or human
    verification."""

    return [
        row
        for row in requirements
        if row.get("status") in ("pass", "not_applicable")
        and (row.get("needs_runtime") or row.get("needs_human"))
        and row.get("verification_method") in (None, "static", "tool")
    ]


def status_counts(requirements: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(row.get("status") for row in requirements)
    return {status: counts.get(status, 0) for status in REQUIREMENT_STATUSES}


def not_tested_counts(requirements: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(row.get("reason") for row in requirements if row.get("status") == "not_tested")
    return {reason: counts.get(reason, 0) for reason in NOT_TESTED_REASONS}


def _usage_tokens(usage: Any) -> dict[str, int]:
    totals: Counter[str] = Counter()
    if not isinstance(usage, dict):
        return {}
    sources = [usage]
    if isinstance(usage.get("usage"), dict):
        sources.append(usage["usage"])
    for source in sources:
        for key, value in source.items():
            if "token" in str(key) and isinstance(value, int | float) and not isinstance(value, bool):
                totals[str(key)] += int(value)
    return dict(totals)


def job_statistics(jobs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per-stage job counts, attempts, run time and token totals (plan rows excluded)."""

    stages: dict[str, dict[str, Any]] = {}
    for job in jobs:
        if job.get("kind") == "plan":
            continue
        stage = str(job.get("stage"))
        stats = stages.setdefault(
            stage,
            {
                "stage": stage,
                "jobs": 0,
                "by_status": Counter(),
                "model_jobs": 0,
                "attempts": 0,
                "run_time_ms": 0,
                "tokens": Counter(),
            },
        )
        stats["jobs"] += 1
        stats["by_status"][str(job.get("status"))] += 1
        if job.get("kind") == "model":
            stats["model_jobs"] += 1
        stats["attempts"] += int(job.get("attempts") or 0)
        stats["run_time_ms"] += int(job.get("run_time_ms") or 0)
        stats["tokens"].update(_usage_tokens(job.get("raw_token_usage")))
    out = []
    for stats in stages.values():
        out.append({**stats, "by_status": dict(stats["by_status"]), "tokens": dict(stats["tokens"])})
    return out


def assurance_statement(
    requirements: list[dict[str, Any]],
    *,
    level: int,
    evidence_available: bool,
    revision: str,
) -> dict[str, Any]:
    """Decide and word the assurance statement. Pure."""

    counts = status_counts(requirements)
    applicable = [row for row in requirements if row.get("status") != "not_applicable"]
    not_tested = [row for row in applicable if row.get("status") == "not_tested"]
    unsupported = [
        row for row in applicable if row.get("status") in ("pass", "fail") and not _has_verified_evidence(row)
    ]
    reasons: list[str] = []
    if not requirements:
        reasons.append(f"no ASVS level {level} requirement was consolidated")
    if not evidence_available:
        reasons.append("the engine could not read the workspace, so no evidence could be verified")
    if not_tested:
        by_reason = not_tested_counts(requirements)
        detail = ", ".join(
            f"{count} {NOT_TESTED_LABELS[reason].lower()}" for reason, count in by_reason.items() if count
        )
        reasons.append(f"{len(not_tested)} applicable requirement(s) are not tested ({detail})")
    if unsupported:
        reasons.append(f"{len(unsupported)} requirement decision(s) lack verified evidence")
    static_only = static_only_decisions(requirements)
    if static_only:
        reasons.append(
            f"{len(static_only)} pass or not-applicable decision(s) rest on static analysis alone for requirements "
            "that need runtime or human verification"
        )
    review = [row for row in not_tested if row.get("reason") == "requires_review"]
    if review:
        reasons.append(f"{len(review)} requirement(s) require review because findings conflict with the decision")
    if requirements and not applicable:
        reasons.append("every requirement was judged not applicable; nothing was verified")
    established = not reasons
    scope = f"OWASP ASVS 5.0.0 level {level}"
    failing = sum(1 for row in applicable if row.get("status") == "fail")
    meets_level = established and failing == 0
    if failing:
        outcome = (
            f"{failing} applicable requirement(s) fail with verified evidence, so the application does not meet "
            f"{scope}."
        )
    elif meets_level:
        outcome = (
            f"No applicable requirement fails; within the limits of static analysis, the application meets the "
            f"assessed {scope} requirements."
        )
    else:
        outcome = (
            f"No applicable requirement fails, but not every applicable requirement was decided, so conformance "
            f"with {scope} is not shown."
        )
    if established:
        statement = (
            f"All {len(applicable)} applicable {scope} requirements were decided as pass or fail with verified "
            f"evidence ({counts['pass']} pass, {counts['fail']} fail; {counts['not_applicable']} not applicable "
            f"with verified evidence). Within the limits of static analysis of revision {revision}, the assessed "
            "requirements are fully covered."
        )
    else:
        statement = f"Comprehensive assurance is NOT established for {scope} on revision {revision}."
    return {
        "established": established,
        "statement": statement,
        "reasons": reasons,
        "scope": scope,
        "failing_requirements": failing,
        "meets_level": meets_level,
        "outcome": outcome,
        "static_only_decisions": len(static_only),
        "requires_review": len(review),
    }


def member_source_revision(commit_sha: Any, scans: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Where the assessed revision comes from. Pure.

    ``{"kind": "commit" | "declared" | "not_recorded", "commit": str | None}``: the scanned
    commit; for local snapshots, the source commit every member scan declares (the backend
    rejects member scans that disagree), else ``not_recorded``.
    """

    commit = str(commit_sha or "").strip()
    if commit and commit != LOCAL_SNAPSHOT_REVISION:
        return {"kind": "commit", "commit": commit}
    declared = [declared_source_revision(scan) for scan in scans or []]
    if declared and all(declared):
        shortest = min(declared, key=len)
        if all(value.startswith(shortest) for value in declared):
            return {"kind": "declared", "commit": max(declared, key=len)}
    return {"kind": "not_recorded", "commit": None}


def report_revision(
    commit_sha: Any, surface: dict[str, Any] | None, source_revision: dict[str, Any] | None = None
) -> str:
    """The scanned commit; for a local snapshot its declared source commit and content digest."""

    commit = str(commit_sha or "").strip()
    if commit and commit != LOCAL_SNAPSHOT_REVISION:
        return commit
    snapshot = (surface or {}).get("snapshot") if isinstance(surface, dict) else None
    digest = ""
    if isinstance(snapshot, dict) and snapshot.get("sha256"):
        partial = "" if snapshot.get("complete") else ", partial"
        digest = f"content SHA-256 {str(snapshot['sha256'])[:16]}{partial}"
    if source_revision and source_revision.get("kind") == "declared":
        return f"{source_revision['commit']} (local snapshot, declared source commit{'; ' + digest if digest else ''})"
    if commit == LOCAL_SNAPSHOT_REVISION or source_revision is not None:
        return f"local snapshot, revision not recorded{f' ({digest})' if digest else ''}"
    if digest:
        return f"local snapshot ({digest})"
    return commit or "HEAD"


def apply_revision_to_assurance(assurance: dict[str, Any], source_revision: dict[str, Any]) -> dict[str, Any]:
    """Withhold the assurance statement when the assessed revision is not recorded. Pure."""

    if source_revision.get("kind") != "not_recorded":
        return assurance
    scope = assurance.get("scope") or "the assessed standard"
    reason = (
        "the assessment is not tied to an immutable revision: its member scans are local snapshots without a "
        "recorded source commit"
    )
    statement = str(assurance.get("statement") or "")
    if assurance.get("established") or not statement.startswith("Comprehensive assurance is NOT established"):
        statement = f"Comprehensive assurance is NOT established for {scope}: the assessed revision is not recorded."
    outcome = assurance.get("outcome")
    if not assurance.get("failing_requirements"):
        outcome = (
            "No applicable requirement fails in the analysed snapshot, but the snapshot is not tied to a recorded "
            f"revision, so conformance with {scope} is not shown for any identifiable revision."
        )
    return {
        **assurance,
        "established": False,
        "meets_level": False,
        "statement": statement,
        "outcome": outcome,
        "immutable_revision": False,
        "reasons": [*list(assurance.get("reasons") or []), reason],
    }


def _finding_location(finding: dict[str, Any]) -> str:
    path = str(finding.get("file_path") or "")
    line = int(finding.get("line") or 0)
    return f"{path}:{line}" if path and line > 0 else path


def _provenance(record: dict[str, Any], members: list[dict[str, Any]], tool_names: dict[int, str]) -> dict[str, Any]:
    workflows: set[str] = set()
    tools: set[str] = set()
    scans: set[int] = set()
    for member in [record, *members]:
        if member.get("source_kind") == "tool_finding":
            tool_run_id = member.get("source_tool_run_id")
            tools.add(tool_names.get(int(tool_run_id), "tool") if tool_run_id is not None else "tool")
        else:
            if member.get("source_workflow_name"):
                workflows.add(str(member["source_workflow_name"]))
            if member.get("source_scan_id") is not None:
                scans.add(int(member["source_scan_id"]))
    return {
        "workflows": sorted(workflows),
        "tools": sorted(tools),
        "scan_ids": sorted(scans),
        "member_finding_ids": sorted(int(member["id"]) for member in members),
    }


def _merged_findings(members: list[dict[str, Any]], tool_names: dict[int, str]) -> list[dict[str, Any]]:
    """Members merged into a canonical finding, so a reader can see every issue the cluster names."""

    out = []
    for member in sorted(members, key=lambda item: int(item["id"])):
        finding = member.get("finding") if isinstance(member.get("finding"), dict) else {}
        if member.get("source_kind") == "tool_finding":
            tool_run_id = member.get("source_tool_run_id")
            source = tool_names.get(int(tool_run_id), "tool") if tool_run_id is not None else "tool"
        else:
            source = member.get("source_workflow_name") or "scan"
        out.append(
            {
                "id": int(member["id"]),
                "title": finding.get("title"),
                "cwe": member.get("cwe"),
                "location": _finding_location(finding),
                "evidence_locations": list(finding.get("evidence_locations") or [])[:10],
                "source": source,
            }
        )
    return out


def _dedupe_view(record: dict[str, Any]) -> dict[str, Any] | None:
    """Traceability of the de-duplication decision for a canonical finding (``None`` before it was recorded)."""

    details = record.get("dedupe_details")
    if not isinstance(details, dict) or "member_ids" not in details:
        return None
    gap = details.get("control_gap_group") if isinstance(details.get("control_gap_group"), dict) else None
    return {
        "affected_locations": list(details.get("affected_locations") or []),
        "distinct_locations": list(details.get("distinct_locations") or []),
        "impact_classes": list(details.get("impact_classes") or []),
        "cwes": list(details.get("cwes") or []),
        "control_gap_group": gap,
        "related": [item for item in details.get("related") or [] if isinstance(item, dict)],
        "split_reasons": sorted(
            {
                str(reason)
                for check in details.get("post_check") or []
                if isinstance(check, dict)
                for reason in check.get("reasons") or []
            }
        ),
        "review": bool(details.get("review")),
    }


def _severity_view(severity: dict[str, Any]) -> dict[str, Any] | None:
    """The separate severity dimensions of the evidence-based ranker (``None`` for other rankers)."""

    technical = severity.get("technical_severity")
    if not isinstance(technical, dict):
        return None
    cvss = technical.get("cvss") if isinstance(technical.get("cvss"), dict) else None
    exploitability = severity.get("exploitability") if isinstance(severity.get("exploitability"), dict) else {}
    confidence = severity.get("confidence") if isinstance(severity.get("confidence"), dict) else {}
    business = severity.get("business_risk") if isinstance(severity.get("business_risk"), dict) else {}
    change = technical.get("level_change") if isinstance(technical.get("level_change"), dict) else None
    return {
        "model": severity.get("severity_model"),
        "technical": {
            "level": technical.get("level"),
            "computed_level": technical.get("computed_level"),
            "method": technical.get("method"),
            "cvss": (
                {key: cvss.get(key) for key in ("version", "vector", "score", "severity")} if cvss is not None else None
            ),
            "cvss_not_applicable": technical.get("cvss_not_applicable"),
            "rubric_justification": technical.get("rubric_justification"),
            "level_change": (
                {key: change.get(key) for key in ("category", "reason", "accepted")} if change is not None else None
            ),
            "rated_scenario": technical.get("rated_scenario"),
            "chain_finding_ids": list(technical.get("chain_finding_ids") or []),
        },
        "exploitability": {
            key: exploitability.get(key)
            for key in ("attacker_position", "privileges_required", "user_interaction", "preconditions", "maturity")
        },
        "confidence": {key: confidence.get(key) for key in ("level", "model_level", "cap_from_validation", "basis")},
        "business_risk": {key: business.get(key) for key in ("level", "basis", "source")},
        "review": list(severity.get("review") or []),
    }


def canonical_findings_section(findings: list[dict[str, Any]], tool_runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    tool_names = {
        int(run["id"]): f"{run.get('tool_name') or 'tool'} {run.get('tool_version') or ''}".strip() for run in tool_runs
    }
    members_by_canonical: dict[int, list[dict[str, Any]]] = {}
    for record in findings:
        if record.get("is_canonical") is False and record.get("canonical_id") is not None:
            members_by_canonical.setdefault(int(record["canonical_id"]), []).append(record)
    out: list[dict[str, Any]] = []
    for record in findings:
        if record.get("is_canonical") is False:
            continue
        finding = record.get("finding") if isinstance(record.get("finding"), dict) else {}
        validation = record.get("validation") if isinstance(record.get("validation"), dict) else {}
        severity = record.get("severity") if isinstance(record.get("severity"), dict) else {}
        out.append(
            {
                "id": int(record["id"]),
                "rank": record.get("rank"),
                "impact_level": record.get("impact_level"),
                "title": finding.get("title"),
                "summary": validation.get("summary") or finding.get("summary"),
                "finding_class": record.get("finding_class"),
                "cwe": record.get("cwe"),
                "cwe_status": record.get("cwe_status"),
                "asvs_requirements": list(record.get("asvs_requirements") or []),
                "verdict": record.get("validation_verdict") or "not_validated",
                "verdict_reasoning": validation.get("verdict_reasoning"),
                "verdict_reason": validation.get("verdict_reason"),
                "nature": validation.get("nature"),
                "model_verdict": validation.get("model_verdict"),
                "model_verdict_reason": validation.get("model_verdict_reason"),
                "reachable": validation.get("reachable"),
                "intent_question": validation.get("intent_question") or None,
                "downgrade_reason": validation.get("downgrade_reason"),
                "validation_error": validation.get("error") if validation.get("status") == "failed" else None,
                "verified_evidence_count": validation.get("verified_evidence_count", 0),
                "location": _finding_location(finding),
                "evidence_locations": list(finding.get("evidence_locations") or [])[:10],
                "dedupe_method": record.get("dedupe_method"),
                "dedupe": _dedupe_view(record),
                "provenance": _provenance(record, members_by_canonical.get(int(record["id"]), []), tool_names),
                "merged_findings": _merged_findings(members_by_canonical.get(int(record["id"]), []), tool_names),
                "severity_reasoning": severity.get("reasoning"),
                "severity": _severity_view(severity),
                "recommendation": finding.get("recommendation"),
            }
        )
    out.sort(
        key=lambda item: (
            item["rank"] is None,
            item["rank"] if item["rank"] is not None else 0,
            IMPACT_ORDER.get(str(item["impact_level"]), 5),
            item["id"],
        )
    )
    return out


def not_validated_reasons(
    items: list[dict[str, Any]], *, assessment: dict[str, Any], jobs: list[dict[str, Any]]
) -> dict[int, str]:
    """Why each canonical finding without a verdict was not validated."""

    configuration = assessment.get("configuration") if isinstance(assessment.get("configuration"), dict) else {}
    stages = configuration.get("stages") if isinstance(configuration.get("stages"), dict) else {}
    disabled = stages.get("validation") is False
    skipped: set[int] = set()
    planned = False
    for job in jobs:
        if job.get("stage") != "validation":
            continue
        planned = True
        if job.get("kind") == "plan" and isinstance(job.get("output_json"), dict):
            skipped.update(int(value) for value in job["output_json"].get("skipped_finding_ids") or [])
            for entry in job["output_json"].get("refreshes") or []:
                if isinstance(entry, dict):
                    skipped.update(int(value) for value in entry.get("skipped_finding_ids") or [])
    out: dict[int, str] = {}
    for item in items:
        if item["verdict"] != "not_validated":
            continue
        if item.get("validation_error"):
            out[item["id"]] = f"validation_failed: {bounded_text(item['validation_error'], 300)}"
        elif disabled:
            out[item["id"]] = "stage_disabled: the validation stage was switched off for this assessment"
        elif item["id"] in skipped:
            out[item["id"]] = "job_limit: the assessment's job limit was reached before this finding was validated"
        elif planned:
            out[item["id"]] = "not_run: no validation result was recorded for this finding"
        else:
            out[item["id"]] = "pending: the validation stage has not run yet"
    return out


def job_limit_summary(
    analysis_completeness: dict[str, Any] | None,
    stage_notes: dict[str, Any],
    refreshes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Where a job limit cut work: member scans with units not started, and assessment stage plans."""

    scans = []
    for row in (analysis_completeness or {}).get("scans") or []:
        not_started = int(((row.get("unit_counts") or {}).get("not_started")) or 0)
        if not_started:
            scans.append({"scan_id": row.get("scan_id"), "workflow": row.get("workflow"), "not_started": not_started})
    stages = [
        {"stage": stage, "planned": int(note.get("planned") or 0), "skipped": int(note.get("skipped") or 0)}
        for stage, note in stage_notes.items()
        if note.get("skipped_reason") == "job_limit" and int(note.get("skipped") or 0) > 0
    ]
    for item in refreshes:
        for stage, entry in (item.get("stages") or {}).items():
            if entry.get("skipped_reason") == "job_limit" and int(entry.get("skipped") or 0) > 0:
                stages.append(
                    {
                        "stage": stage,
                        "refresh": item.get("round"),
                        "planned": int(entry.get("planned") or 0),
                        "skipped": int(entry.get("skipped") or 0),
                    }
                )
    return {"cut": bool(scans or stages), "scans": scans, "assessment_stages": stages}


def _chapter_counts(requirements: list[dict[str, Any]], catalog: AsvsCatalog, level: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for chapter in catalog.chapters(level):
        chapter_rows = [row for row in requirements if row.get("chapter_id") == chapter["chapter_id"]]
        rows.append({**chapter, "total": len(chapter_rows), **status_counts(chapter_rows)})
    return rows


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


def build_report(
    *,
    assessment: dict[str, Any],
    member_scans: list[dict[str, Any]],
    tool_runs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    requirements: list[dict[str, Any]],
    catalog: AsvsCatalog,
    surface: dict[str, Any] | None,
    jobs: list[dict[str, Any]],
    stage_notes: dict[str, Any],
    technology_profile: dict[str, Any] | None,
    evidence_available: bool,
    generated_at: str,
    completeness: dict[str, Any] | None = None,
    scans: list[dict[str, Any]] | None = None,
    refreshes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    level = int(assessment.get("asvs_level") or 2)
    refreshes = list(refreshes or [])
    source_revision = member_source_revision(assessment.get("commit_sha"), scans)
    revision = report_revision(
        assessment.get("commit_sha"),
        surface,
        source_revision if assessment.get("commit_sha") == LOCAL_SNAPSHOT_REVISION else None,
    )
    requirement_text = {requirement.id: requirement for requirement in catalog.requirements(level)}
    requirement_rows = []
    for row in requirements:
        requirement = requirement_text.get(row.get("requirement_id"))
        requirement_rows.append(
            {
                **row,
                "text": requirement.text if requirement else None,
                "section_name": requirement.section_name if requirement else None,
                "chapter_name": requirement.chapter_name if requirement else None,
            }
        )
    canonical = canonical_findings_section(findings, tool_runs)
    reasons = not_validated_reasons(canonical, assessment=assessment, jobs=jobs)
    for item in canonical:
        item["not_validated_reason"] = reasons.get(item["id"])
    verdicts = Counter(item["verdict"] for item in canonical)
    analysis_completeness = completeness_section(completeness)
    return {
        "report_version": REPORT_VERSION,
        "generated_at": generated_at,
        "assessment": {
            "id": assessment.get("id"),
            "name": assessment.get("name"),
            "status": assessment.get("status"),
            "created_at": str(assessment.get("created_at") or "") or None,
            "started_at": str(assessment.get("started_at") or "") or None,
        },
        "target": {
            "repo_full": assessment.get("repo_full"),
            "commit_sha": assessment.get("commit_sha"),
            "revision": revision,
            "source_revision": source_revision,
            "snapshot": (surface or {}).get("snapshot") if isinstance(surface, dict) else None,
        },
        "standard": {**catalog.attribution, "level": level},
        "model_selection": {
            "model_provider": assessment.get("model_provider"),
            "model": assessment.get("model"),
            "harness": assessment.get("harness"),
            "thinking_effort": assessment.get("thinking_effort"),
        },
        "configuration": assessment.get("configuration") or {},
        "member_scans": member_scans,
        "tool_runs": [
            {
                "id": run.get("id"),
                "tool_name": run.get("tool_name"),
                "tool_version": run.get("tool_version"),
                "category": run.get("category"),
                "input_format": run.get("input_format"),
                "target_description": run.get("target_description"),
                "status": run.get("status"),
                "finding_count": run.get("finding_count"),
                "error": run.get("error"),
                "summary": run.get("summary") or {},
            }
            for run in tool_runs
        ],
        "technology_profile": technology_profile,
        "assurance": apply_revision_to_assurance(
            apply_completeness_to_assurance(
                assurance_statement(
                    requirement_rows, level=level, evidence_available=evidence_available, revision=revision
                ),
                analysis_completeness,
            ),
            source_revision,
        ),
        "analysis_completeness": analysis_completeness,
        "job_limits": job_limit_summary(analysis_completeness, stage_notes, refreshes),
        "refreshes": refreshes,
        "requirement_counts": {
            "total": len(requirement_rows),
            "mapping_conflicts": sum(1 for row in requirement_rows if row.get("mapping_conflicts")),
            **status_counts(requirement_rows),
            "not_tested_by_reason": not_tested_counts(requirement_rows),
            "needs_runtime": sum(1 for row in requirement_rows if row.get("needs_runtime")),
            "needs_human": sum(1 for row in requirement_rows if row.get("needs_human")),
            "requires_review": sum(
                1
                for row in requirement_rows
                if row.get("status") == "not_tested" and row.get("reason") == "requires_review"
            ),
            "static_only_decisions": len(static_only_decisions(requirement_rows)),
            "verification_methods": dict(
                sorted(Counter(str(row.get("verification_method") or "none") for row in requirement_rows).items())
            ),
        },
        "chapters": _chapter_counts(requirement_rows, catalog, level),
        "requirements": requirement_rows,
        "findings": {
            "canonical_count": len(canonical),
            "total_count": len(findings),
            "by_verdict": dict(sorted(verdicts.items())),
            "by_verdict_reason": dict(
                sorted(Counter(item["verdict_reason"] for item in canonical if item.get("verdict_reason")).items())
            ),
            "items": canonical,
        },
        "surface": surface,
        "jobs": job_statistics(jobs),
        "stage_notes": stage_notes,
        "evidence_available": evidence_available,
        "limitations": list(STATIC_LIMITATIONS),
    }


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def md_cell(value: Any, limit: int = 300) -> str:
    text = bounded_text(value, limit) if not isinstance(value, list) else ", ".join(str(item) for item in value)
    text = text.replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    return bounded_text(text, limit) or "-"


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    if not rows:
        return ["_None._", ""]
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines.extend("| " + " | ".join(md_cell(cell) for cell in row) + " |" for row in rows)
    lines.append("")
    return lines


def _evidence_paths(row: dict[str, Any], limit: int = 4) -> str:
    out: list[str] = []
    for item in row.get("evidence") or []:
        if not isinstance(item, dict) or item.get("verified") is not True:
            continue
        if item.get("kind") == "location":
            out.append(f"{item.get('path')}:{item.get('line_start')}")
        else:
            expectation = item.get("expectation")
            out.append(f"search {expectation} `{str(item.get('pattern'))[:60]}` in {item.get('path_glob') or '**'}")
        if len(out) >= limit:
            break
    return "; ".join(out)


def _finding_label(item: dict[str, Any]) -> str:
    return f"#{item['id']} {item.get('title') or ''}".strip()


def _verdict_sections(items: list[dict[str, Any]]) -> list[str]:
    """Findings that are not confirmed stay visible, each with the reason it was not confirmed."""

    lines: list[str] = []
    rejected = [item for item in items if item.get("verdict") == "false_positive"]
    if rejected:
        lines.extend(
            [
                "### Rejected as false positives",
                "",
                "The validator rejected these claims with verified evidence. They do not affect requirement "
                "decisions; check the reason and the evidence before dismissing them.",
                "",
            ]
        )
        lines.extend(
            _table(
                ["Finding", "Reason", "Nature", "Verified evidence", "Location", "Reasoning"],
                [
                    [
                        _finding_label(item),
                        item.get("verdict_reason") or "not recorded",
                        item.get("nature") or "-",
                        item.get("verified_evidence_count", 0),
                        item.get("location"),
                        item.get("verdict_reasoning"),
                    ]
                    for item in rejected
                ],
            )
        )
    unreachable = [
        item
        for item in items
        if item.get("reachable") == "no"
        or item.get("nature") == "unreachable_functionality"
        or item.get("verdict_reason") == "not_reachable"
    ]
    if unreachable:
        lines.extend(
            [
                "### Unreachable findings",
                "",
                "Weaknesses whose affected code or functionality the validator found not to be reached by "
                "untrusted input. An affected component that ships stays a finding (component hygiene).",
                "",
            ]
        )
        lines.extend(
            _table(
                ["Finding", "Verdict", "Reason", "Nature", "Location"],
                [
                    [
                        _finding_label(item),
                        item.get("verdict"),
                        item.get("verdict_reason") or "-",
                        item.get("nature") or "-",
                        item.get("location"),
                    ]
                    for item in unreachable
                ],
            )
        )
    questions = [item for item in items if item.get("verdict") == "needs_human"]
    if questions:
        lines.extend(["### Questions for a reviewer", ""])
        lines.extend(
            _table(
                ["Finding", "Reason", "Question"],
                [
                    [_finding_label(item), item.get("verdict_reason") or "-", item.get("intent_question") or "-"]
                    for item in questions
                ],
            )
        )
    undecided = [item for item in items if item.get("verdict") in ("inconclusive", "needs_runtime")]
    if undecided:
        lines.extend(["### Inconclusive and runtime-dependent findings", ""])
        lines.extend(
            _table(
                ["Finding", "Verdict", "Reason", "Engine note"],
                [
                    [
                        _finding_label(item),
                        item.get("verdict"),
                        item.get("verdict_reason") or "-",
                        item.get("downgrade_reason") or "-",
                    ]
                    for item in undecided
                ],
            )
        )
    not_validated = [item for item in items if item.get("verdict") == "not_validated"]
    if not_validated:
        lines.extend(["### Not validated", ""])
        lines.extend(
            _table(
                ["Finding", "Reason"],
                [[_finding_label(item), item.get("not_validated_reason") or "-"] for item in not_validated],
            )
        )
    return lines


def render_job_limits_markdown(job_limits: dict[str, Any]) -> list[str]:
    if not job_limits.get("cut"):
        return []
    lines = ["## Job limits", "", "**Work was cut by a job limit; the results below do not cover it.**", ""]
    for row in job_limits.get("scans") or []:
        lines.append(
            f"- Member scan {md_cell(row.get('scan_id'))} ({md_cell(row.get('workflow'))}): "
            f"{int(row.get('not_started') or 0)} analysis unit(s) not started at the scan's job limit."
        )
    for row in job_limits.get("assessment_stages") or []:
        where = f"refresh {row['refresh']} " if row.get("refresh") is not None else ""
        lines.append(
            f"- Assessment {where}{md_cell(row.get('stage'))}: {int(row.get('planned') or 0)} job(s) planned, "
            f"{int(row.get('skipped') or 0)} skipped at the assessment's job limit."
        )
    lines.append("")
    return lines


def render_refreshes_markdown(refreshes: list[dict[str, Any]]) -> list[str]:
    if not refreshes:
        return []
    lines = ["## Refresh history", ""]
    for item in refreshes:
        stages = item.get("stages") or {}
        collect = stages.get("collect") or {}
        dedupe = stages.get("dedupe") or {}
        validation = stages.get("validation") or {}
        ranking = stages.get("ranking") or {}
        requirements = stages.get("requirements") or {}
        lines.append(
            f"- Refresh {md_cell(item.get('round'))} (requested {md_cell(item.get('requested_at'))}, "
            f"{md_cell(item.get('state'))}): {int(collect.get('collected') or 0)} new finding(s) collected; "
            f"{int(dedupe.get('new_canonical') or 0)} new canonical, "
            f"{int(dedupe.get('joined_existing') or 0)} joined existing findings; "
            f"{int(validation.get('planned_findings') or 0)} validated "
            f"({int(validation.get('skipped') or 0)} skipped); "
            f"{int(ranking.get('ranked') or 0)} ranked; "
            f"{int(requirements.get('planned') or 0)} ASVS section(s) re-assessed "
            f"({md_cell(requirements.get('affected_section_ids') or [])}). "
            "Earlier verdicts, ranks and section results were kept."
        )
        integrity = item.get("integrity") if isinstance(item.get("integrity"), dict) else None
        if integrity and integrity.get("checked"):
            lines.append(
                f"  - Integrity check {'passed' if integrity.get('passed') else 'FAILED'}: "
                f"{int(integrity.get('findings_before') or 0)} finding(s) held before the refresh compared, "
                f"{int(integrity.get('violations') or 0)} changed or lost without being a target of the refresh."
            )
            override = integrity.get("overridden") if isinstance(integrity.get("overridden"), dict) else None
            if override and integrity.get("override_applied"):
                lines.append(
                    f"  - Integrity failure acknowledged by {md_cell(override.get('by'))} at "
                    f"{md_cell(override.get('at'))}; the round completed without restoring the affected "
                    f"findings. Reason: {md_cell(override.get('reason'))}"
                )
        elif integrity:
            lines.append(f"  - Integrity check not run: {md_cell(integrity.get('reason'))}")
        for stage, entry in stages.items():
            unprocessed = [
                *(entry.get("skipped_finding_ids") or []),
                *(entry.get("not_compared_finding_ids") or []),
                *(entry.get("unranked_finding_ids") or []),
            ]
            if unprocessed or entry.get("skipped_section_ids"):
                lines.append(
                    f"  - {md_cell(stage)} not processed: findings {md_cell(unprocessed or [])}; "
                    f"sections {md_cell(entry.get('skipped_section_ids') or [])}"
                )
    lines.append("")
    return lines


def render_markdown(report: dict[str, Any]) -> str:
    assessment = report["assessment"]
    target = report["target"]
    standard = report["standard"]
    selection = report["model_selection"]
    counts = report["requirement_counts"]
    assurance = report["assurance"]
    lines: list[str] = [
        f"# Security assessment: {md_cell(assessment.get('name'), 200)}",
        "",
        f"- Target: `{md_cell(target.get('repo_full'), 200)}` at "
        f"`{md_cell(target.get('revision') or target.get('commit_sha'), 120)}`",
        f"- Standard: OWASP ASVS {standard.get('version')} level {standard.get('level')}",
        f"- Model: {md_cell(selection.get('model_provider'))} / {md_cell(selection.get('model'))} via "
        f"{md_cell(selection.get('harness'))} (effort {md_cell(selection.get('thinking_effort'))})",
        f"- Generated: {report.get('generated_at')}",
        "",
        "## Assurance statement",
        "",
        f"**{assurance['statement']}**",
        "",
    ]
    if assurance.get("outcome"):
        lines.extend([f"Outcome: {assurance['outcome']}", ""])
    if assurance["reasons"]:
        lines.append("Reasons:")
        lines.append("")
        lines.extend(f"- {reason}" for reason in assurance["reasons"])
        lines.append("")
    lines.extend(["Limitations:", ""])
    lines.extend(f"- {item}" for item in report.get("limitations") or [])
    lines.append("")
    lines.extend(render_job_limits_markdown(report.get("job_limits") or {}))
    lines.extend(render_refreshes_markdown(report.get("refreshes") or []))

    completeness = report.get("analysis_completeness")
    if completeness:
        lines.extend(render_completeness_markdown(completeness, table=_table))

    lines.extend(["## Requirement status", ""])
    if completeness and completeness.get("requirement_caveat"):
        lines.extend([f"> **Caveat:** {completeness['requirement_caveat']}", ""])
    lines.extend(
        _table(
            [
                "Total",
                "Pass",
                "Fail",
                "Not applicable",
                "Not tested",
                "Requires review",
                "Needs runtime",
                "Needs human",
                "Static-only decisions",
            ],
            [
                [
                    counts["total"],
                    counts["pass"],
                    counts["fail"],
                    counts["not_applicable"],
                    counts["not_tested"],
                    counts.get("requires_review", 0),
                    counts["needs_runtime"],
                    counts["needs_human"],
                    counts.get("static_only_decisions", 0),
                ]
            ],
        )
    )
    lines.extend(["### By chapter", ""])
    lines.extend(
        _table(
            ["Chapter", "Total", "Pass", "Fail", "N/A", "Not tested"],
            [
                [
                    f"{row['chapter_id']} {row['chapter_name']}",
                    row["total"],
                    row["pass"],
                    row["fail"],
                    row["not_applicable"],
                    row["not_tested"],
                ]
                for row in report["chapters"]
            ],
        )
    )

    requirements = report["requirements"]
    lines.extend(["## Failing requirements", ""])
    lines.extend(
        _table(
            ["Requirement", "Text", "Findings", "Decided by", "Method", "Rationale"],
            [
                [
                    row["requirement_id"],
                    row.get("text"),
                    row.get("finding_ids"),
                    row.get("decided_by"),
                    row.get("verification_method"),
                    row.get("rationale"),
                ]
                for row in requirements
                if row.get("status") == "fail"
            ],
        )
    )
    lines.extend(["## Passing requirements (verified evidence)", ""])
    lines.extend(
        _table(
            ["Requirement", "Text", "Method", "Verified evidence", "Rationale"],
            [
                [
                    row["requirement_id"],
                    row.get("text"),
                    row.get("verification_method"),
                    _evidence_paths(row),
                    row.get("rationale"),
                ]
                for row in requirements
                if row.get("status") == "pass"
            ],
        )
    )
    lines.extend(["## Not applicable", ""])
    lines.extend(
        _table(
            ["Requirement", "Text", "Method", "Verified evidence", "Rationale"],
            [
                [
                    row["requirement_id"],
                    row.get("text"),
                    row.get("verification_method"),
                    _evidence_paths(row),
                    row.get("rationale"),
                ]
                for row in requirements
                if row.get("status") == "not_applicable"
            ],
        )
    )
    conflicts = [row for row in requirements if row.get("mapping_conflicts")]
    if conflicts:
        lines.extend(
            [
                f"### Mapping conflicts for review ({len(conflicts)})",
                "",
                "Findings that reach these requirements only through their CWE, in sections judged not applicable. "
                "The section decision stands; check whether the finding belongs to the requirement.",
                "",
            ]
        )
        lines.extend(
            _table(
                ["Requirement", "Status", "Findings (verdict, CWE)"],
                [
                    [
                        row["requirement_id"],
                        row.get("status"),
                        "; ".join(
                            f"#{item.get('finding_id')} ({item.get('verdict')}, {item.get('cwe')})"
                            for item in row["mapping_conflicts"]
                        ),
                    ]
                    for row in conflicts
                ],
            )
        )
    lines.extend(["## Not tested", ""])
    for reason in NOT_TESTED_REASONS:
        rows = [row for row in requirements if row.get("status") == "not_tested" and row.get("reason") == reason]
        lines.extend([f"### {NOT_TESTED_LABELS[reason]} ({len(rows)})", ""])
        lines.extend(
            _table(
                ["Requirement", "Text", "Detail"],
                [[row["requirement_id"], row.get("text"), row.get("rationale")] for row in rows],
            )
        )

    findings = report["findings"]
    lines.extend(
        [
            "## Findings",
            "",
            f"{findings['canonical_count']} canonical finding(s) from {findings['total_count']} collected; "
            "verdicts: " + (", ".join(f"{key} {value}" for key, value in findings["by_verdict"].items()) or "none"),
            "",
        ]
    )
    lines.extend(
        _table(
            ["Rank", "Severity", "Title", "Class", "CWE", "ASVS", "Verdict", "Found by", "Location"],
            [
                [
                    item.get("rank"),
                    item.get("impact_level") or "not ranked",
                    item.get("title"),
                    item.get("finding_class"),
                    item.get("cwe"),
                    item.get("asvs_requirements"),
                    item.get("verdict"),
                    item["provenance"]["workflows"] + item["provenance"]["tools"],
                    item.get("location"),
                ]
                for item in findings["items"]
            ],
        )
    )
    lines.extend(_verdict_sections(findings["items"]))
    merged = [item for item in findings["items"] if item.get("merged_findings")]
    if merged:
        lines.extend(
            [
                "### Merged duplicates",
                "",
                "Findings merged into a canonical finding. Check them when a cluster may hold more than one issue.",
                "",
            ]
        )
        lines.extend(
            _table(
                ["Canonical", "Merged finding", "CWE", "Found by", "Location", "Evidence"],
                [
                    [
                        f"#{item['id']} {item.get('title') or ''}",
                        member.get("title"),
                        member.get("cwe"),
                        member.get("source"),
                        member.get("location"),
                        member.get("evidence_locations") or [],
                    ]
                    for item in merged
                    for member in item["merged_findings"]
                ],
            )
        )
    traced = [item for item in findings["items"] if item.get("dedupe")]
    gaps: dict[str, dict[str, Any]] = {}
    for item in traced:
        gap = item["dedupe"].get("control_gap_group")
        if gap and gap.get("id"):
            gaps.setdefault(str(gap["id"]), gap)
    if gaps:
        lines.extend(
            [
                "### Control-gap groups",
                "",
                "One missing or misconfigured control affects several places. Each instance is its own finding "
                "with its own impact; fixing the shared control resolves the group.",
                "",
            ]
        )
        lines.extend(
            _table(
                ["Group", "Control", "Findings"],
                [
                    [gap_id, gap.get("control") or "-", [f"#{value}" for value in gap.get("finding_ids") or []]]
                    for gap_id, gap in sorted(gaps.items())
                ],
            )
        )
    related_rows = [
        [f"#{item['id']}", f"#{link.get('finding_id')}", link.get("relation"), link.get("reason")]
        for item in traced
        for link in item["dedupe"].get("related") or []
        if int(item["id"]) < int(link.get("finding_id") or 0)
    ]
    if related_rows:
        lines.extend(
            [
                "### Related findings",
                "",
                "Separate findings that belong together (an advisory and a first-party flaw, a chain, the same "
                "component, or a proposed duplicate the engine split for review).",
                "",
            ]
        )
        lines.extend(_table(["Finding", "Related to", "Relation", "Reason"], related_rows))
    spread = [
        item for item in traced if len(item["dedupe"].get("distinct_locations") or []) > 1 or item["dedupe"]["review"]
    ]
    if spread:
        lines.extend(["### Affected locations and de-duplication review", ""])
        lines.extend(
            _table(
                ["Finding", "Locations", "Impacts", "Split reasons", "Review"],
                [
                    [
                        f"#{item['id']} {item.get('title') or ''}",
                        item["dedupe"].get("distinct_locations") or [],
                        item["dedupe"].get("impact_classes") or [],
                        item["dedupe"].get("split_reasons") or [],
                        "yes" if item["dedupe"]["review"] else "no",
                    ]
                    for item in spread
                ],
            )
        )

    lines.extend(["## Deterministic tool runs", ""])
    lines.extend(
        _table(
            ["Tool", "Version", "Category", "Format", "Status", "Findings", "Error"],
            [
                [
                    run.get("tool_name"),
                    run.get("tool_version"),
                    run.get("category"),
                    run.get("input_format"),
                    run.get("status"),
                    run.get("finding_count"),
                    run.get("error"),
                ]
                for run in report["tool_runs"]
            ],
        )
    )
    lines.extend(["## Member scans", ""])
    lines.extend(
        _table(
            ["Scan", "Workflows", "Collected findings"],
            [
                [scan.get("id"), scan.get("workflow_names"), scan.get("finding_count")]
                for scan in report["member_scans"]
            ],
        )
    )

    surface = report.get("surface") or {}
    lines.extend(["## Surface coverage", ""])
    if surface.get("available"):
        lines.append(
            f"{surface['files_covered']} of {surface['files_total']} first-party files are referenced by the member "
            "scans, findings, evidence or tool results."
        )
        lines.append("")
        lines.extend(
            _table(
                ["Category", "Files", "Covered", "Coverage %"],
                [
                    [category, stats["total"], stats["covered"], stats.get("coverage_percent")]
                    for category, stats in surface["by_category"].items()
                ],
            )
        )
        for category, paths in surface.get("uncovered", {}).items():
            if paths:
                total = surface.get("uncovered_counts", {}).get(category, len(paths))
                lines.append(
                    f"Uncovered {category} files ({total}): " + ", ".join(f"`{md_cell(p, 200)}`" for p in paths[:50])
                )
                lines.append("")
    else:
        lines.extend([f"Surface coverage unavailable: {md_cell(surface.get('reason'))}", ""])
    inventory = surface.get("inventory") or []
    if inventory:
        lines.extend(["### Inventory units per member scan", ""])
        lines.extend(
            _table(
                ["Scan", "Inventory units", "Units after completeness check", "Added by completeness check"],
                [
                    [
                        row["scan_id"],
                        row["inventory_units"],
                        row["completeness_units"],
                        row["added_by_completeness_check"],
                    ]
                    for row in inventory
                ],
            )
        )

    lines.extend(["## Jobs", ""])
    lines.extend(
        _table(
            ["Stage", "Jobs", "Status", "Attempts", "Run time (s)", "Tokens"],
            [
                [
                    row["stage"],
                    row["jobs"],
                    ", ".join(f"{key} {value}" for key, value in sorted(row["by_status"].items())),
                    row["attempts"],
                    round(row["run_time_ms"] / 1000, 1),
                    ", ".join(f"{key} {value}" for key, value in sorted(row["tokens"].items())),
                ]
                for row in report["jobs"]
            ],
        )
    )
    notes = report.get("stage_notes") or {}
    if notes:
        lines.extend(["Stage notes:", ""])
        for stage, note in notes.items():
            lines.append(f"- {stage}: {md_cell(note, 500)}")
        lines.append("")

    lines.extend(
        [
            "## Attribution",
            "",
            f"Requirement text: {standard.get('standard')} {standard.get('version')} "
            f"({(standard.get('source') or {}).get('repository', '')}), licensed {standard.get('license')}",
            "",
        ]
    )
    return "\n".join(lines)
