-- 038_assessment_dedupe_details.sql
-- De-duplication traceability for security assessments.
--   dedupe_details  jsonb, written by the dedupe stage. On a canonical finding it
--                   holds the merged members, every affected location and the
--                   analysis or tool that reported it, the union of impact
--                   classes and CWEs, the control-gap group the finding belongs
--                   to, related findings (advisory, chain, same component), the
--                   post-check decisions that split a proposed cluster, and a
--                   review flag. Other members point at their canonical finding.
--                   NULL for findings de-duplicated before this migration.
--   dedupe_method   gains 'pre_merge': deterministic merge of findings at the
--                   same location (lines within 2) with the same known CWE.
-- Additive + idempotent; existing rows and their dedupe_method values stay valid.

ALTER TABLE workflows.assessment_findings
    ADD COLUMN IF NOT EXISTS dedupe_details jsonb;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'assessment_findings_dedupe_method_check'
          AND conrelid = 'workflows.assessment_findings'::regclass
          AND pg_get_constraintdef(oid) NOT LIKE '%pre_merge%'
    ) THEN
        ALTER TABLE workflows.assessment_findings
            DROP CONSTRAINT assessment_findings_dedupe_method_check;
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'assessment_findings_dedupe_method_check'
          AND conrelid = 'workflows.assessment_findings'::regclass
    ) THEN
        ALTER TABLE workflows.assessment_findings
            ADD CONSTRAINT assessment_findings_dedupe_method_check
            CHECK (dedupe_method IS NULL OR dedupe_method IN ('exact', 'llm', 'singleton', 'pre_merge'));
    END IF;
END
$$;
