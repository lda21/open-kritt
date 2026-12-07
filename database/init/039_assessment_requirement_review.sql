-- 039_assessment_requirement_review.sql
-- ASVS requirement decisions gain the not_tested reason 'requires_review':
--   * a confirmed finding (or an unresolved finding named by an explicit ASVS
--     id) maps to a requirement whose section was judged not applicable, or
--   * a confirmed finding relates to the requirement only through an advisory
--     CWE link (a broad CWE or a documentation requirement; see the engine's
--     ASVS CWE link policy).
-- The engine also records in details.method_source whether verification_method
-- came from the model or was derived by the engine, and in details.link_policy
-- the CWE link policy version used. Both are inside the existing details jsonb.
-- Additive + idempotent; existing rows keep their reasons.

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'assessment_requirements_reason_check'
          AND conrelid = 'workflows.assessment_requirements'::regclass
          AND pg_get_constraintdef(oid) NOT LIKE '%requires_review%'
    ) THEN
        ALTER TABLE workflows.assessment_requirements
            DROP CONSTRAINT assessment_requirements_reason_check;
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'assessment_requirements_reason_check'
          AND conrelid = 'workflows.assessment_requirements'::regclass
    ) THEN
        ALTER TABLE workflows.assessment_requirements
            ADD CONSTRAINT assessment_requirements_reason_check
            CHECK (reason IS NULL OR reason IN ('evidence_unverifiable', 'not_assessed', 'needs_runtime',
                                                'needs_human', 'insufficient_evidence', 'requires_review'));
    END IF;
END
$$;
