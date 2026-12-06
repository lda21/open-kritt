"""Free replay of assessment 1 through the deployed deterministic assessment code.

Runs in a throwaway container from the engine image, with the engine source
mounted read-only. The database session is read-only
(default_transaction_read_only=on), and every store write the replayed code
makes is kept in memory, so assessment 1 is never changed. No model is called.

Replayed: requirements consolidation (N/A conflicts), surface coverage, the
report and its assurance outcome, and the dedupe/validation plan the current
code would make for the same findings.
Not replayed (needs model calls): validation, dedupe judgements, ranking,
applicability and requirements answers.
"""

import json
import os
import sys
from collections import Counter

from psycopg.conninfo import conninfo_to_dict, make_conninfo

from open_kritt_engine.assessments import processor as P
from open_kritt_engine.assessments.db import PostgresAssessmentStore
from open_kritt_engine.assessments.evidence import EvidenceRoot
from open_kritt_engine.config import psycopg_database_url
from open_kritt_engine.db import Database

AID = int(sys.argv[1]) if len(sys.argv) > 1 else 1
OUT = "/out"

params = conninfo_to_dict(psycopg_database_url(os.environ.pop("DATABASE_URL")))
params["host"] = "127.0.0.1"
params["options"] = "-c default_transaction_read_only=on"
database = Database(make_conninfo(**params))
del params


class ReplayStore(PostgresAssessmentStore):
    """Reads from the database; keeps every write in memory."""

    def __init__(self, db):
        super().__init__(db)
        self.requirements = {}
        self.job_updates = {}
        self.reports = {}
        self.writes = Counter()

    def replace_requirements(self, conn, assessment_id, rows):
        self.requirements[assessment_id] = [dict(row) for row in rows]
        self.writes["replace_requirements"] += 1

    def load_requirements(self, conn, assessment_id):
        if assessment_id in self.requirements:
            return [dict(row) for row in self.requirements[assessment_id]]
        return super().load_requirements(conn, assessment_id)

    def update_job(self, conn, job_id, **fields):
        self.job_updates.setdefault(int(job_id), {}).update(fields)
        self.writes["update_job"] += 1

    def load_jobs(self, conn, assessment_id, stage=None):
        rows = super().load_jobs(conn, assessment_id, stage)
        return [{**row, **self.job_updates.get(int(row["id"]), {})} for row in rows]

    def store_report(self, conn, assessment_id, report, markdown):
        self.reports[assessment_id] = (report, markdown)
        self.writes["store_report"] += 1

    def touch(self, conn, assessment_id):
        self.writes["touch"] += 1

    def update_finding(self, conn, finding_id, **fields):
        raise RuntimeError("the replay does not change findings")


def dump(name, value):
    with open(os.path.join(OUT, name), "w") as fh:
        json.dump(value, fh, indent=1, sort_keys=True, default=str)


store = ReplayStore(database)
proc = P.AssessmentProcessor(store=store, config=type("Cfg", (), {"data_dir": ""})(), audit_enabled=False)
proc.evidence_root = lambda assessment, scans: EvidenceRoot("/src")

summary = {"assessment_id": AID}
with store.connect() as conn:
    summary["session_read_only"] = conn.execute("SHOW default_transaction_read_only").fetchone()
    try:
        conn.execute("UPDATE public.security_assessments SET updated_at = updated_at WHERE false")
        summary["write_probe"] = "NOT REJECTED"
    except Exception as exc:  # expected: read-only transaction
        summary["write_probe"] = f"rejected: {type(exc).__name__}"
        conn.rollback()
    assessment = store.load_assessment(conn, AID)
    stored = conn.execute(
        "SELECT report, status, stage FROM public.security_assessments WHERE id = %s", (AID,)
    ).fetchone()
    old_requirements = PostgresAssessmentStore.load_requirements(store, conn, AID)
    findings = store.load_findings(conn, AID)
    jobs = store.load_jobs(conn, AID)
if summary["write_probe"] != "rejected: ReadOnlySqlTransaction":
    raise SystemExit(f"read-only session not confirmed: {summary['write_probe']}")
summary["stored_status"] = [stored["status"], stored["stage"]]

# 1. requirements consolidation
with store.connect() as conn:
    proc._consolidate(conn, assessment)
new_requirements = store.requirements[AID]
old_by_id = {row["requirement_id"]: row for row in old_requirements}
new_by_id = {row["requirement_id"]: row for row in new_requirements}
changes = []
for rid in sorted(set(old_by_id) | set(new_by_id)):
    old, new = old_by_id.get(rid) or {}, new_by_id.get(rid) or {}
    if (old.get("status"), old.get("reason")) != (new.get("status"), new.get("reason")):
        changes.append(
            {
                "requirement_id": rid,
                "old": [old.get("status"), old.get("reason")],
                "new": [new.get("status"), new.get("reason")],
                "finding_ids": new.get("finding_ids"),
            }
        )
summary["requirements"] = {
    "old_status_counts": dict(Counter(row["status"] for row in old_requirements)),
    "new_status_counts": dict(Counter(row["status"] for row in new_requirements)),
    "changed": len(changes),
    "status_transitions": dict(Counter(f"{c['old'][0]} -> {c['new'][0]}" for c in changes)),
}
dump("requirements-changes.json", changes)
dump("requirements-replay.json", new_requirements)

# 2. surface coverage
surface_jobs = [j for j in jobs if j["stage"] == "surface" and j.get("kind") == "deterministic"]
old_surface = (surface_jobs[0].get("output_json") or {}).get("surface") if surface_jobs else None
proc._run_surface(assessment, surface_jobs[0])
new_surface = store.job_updates[int(surface_jobs[0]["id"])]["output_json"]["surface"]


def surface_numbers(surface):
    if not isinstance(surface, dict):
        return None
    keep = {k: v for k, v in surface.items() if k not in ("inventory", "uncovered")}
    return keep


summary["surface"] = {"old": surface_numbers(old_surface), "new": surface_numbers(new_surface)}
dump("surface-replay.json", new_surface)

# 3. report and assurance outcome
report_jobs = [j for j in jobs if j["stage"] == "report" and j.get("kind") == "deterministic"]
proc._run_report(assessment, report_jobs[0])
new_report, new_markdown = store.reports[AID]
old_report = stored["report"] or {}
summary["assurance"] = {"old": old_report.get("assurance"), "new": new_report.get("assurance")}
dump("report-replay.json", new_report)
with open(os.path.join(OUT, "report-replay.md"), "w") as fh:
    fh.write(new_markdown)

# 4. dedupe and validation plan the current code would make for the same findings
representatives, groups = P.exact_representatives(findings)
blocks = P.candidate_blocks(representatives, component_names=P.known_component_names(findings))
canonical = [record for record in findings if record.get("is_canonical") is not False]
member_counts = Counter(int(r["canonical_id"]) for r in findings if r.get("canonical_id") is not None)
units = P.validation_units(canonical, dict(member_counts))
actual = Counter((j["stage"], j.get("kind"), j["status"]) for j in jobs)
summary["plan"] = {
    "findings": len(findings),
    "by_source": dict(Counter(r.get("source_kind") for r in findings)),
    "exact_representatives_now": len(representatives),
    "dedupe_candidate_blocks_now": len(blocks),
    "dedupe_model_jobs_in_a1": sum(v for (s, k, _), v in actual.items() if s == "dedupe" and k == "model"),
    "canonical_findings_in_a1": len(canonical),
    "validation_units_now_over_a1_canonicals": len(units),
    "validation_model_jobs_in_a1": sum(v for (s, k, _), v in actual.items() if s == "validation" and k == "model"),
    "multi_finding_units_now": sum(1 for unit in units if len(unit) > 1),
}
summary["writes_kept_in_memory"] = dict(store.writes)
dump("summary.json", summary)
print(json.dumps(summary, indent=1, default=str)[:6000])
