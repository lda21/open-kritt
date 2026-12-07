-- 037_severity_ranker_scoring.sql
-- Severity rankers gain a scoring column that selects how security assessments
-- decide technical severity:
--   definitions     the ranker text is the level definitions the model applies
--                   (default; every existing ranker keeps it, so assessments
--                   ranked before this migration stay reproducible)
--   cvss4_evidence  the model supplies CVSS 4.0 base metrics with an evidence-based
--                   justification per metric and the engine computes the score and
--                   band, or an explicit rubric level where CVSS does not apply
-- The backend seeds "Neutral application security severity v2 (evidence-based
-- CVSS 4.0)" with scoring cvss4_evidence on startup when no ranker has that name.
-- Scan post-processing ignores this column. Additive + idempotent.

ALTER TABLE public.severity_rankers
    ADD COLUMN IF NOT EXISTS scoring text NOT NULL DEFAULT 'definitions';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'severity_rankers_scoring_check'
          AND conrelid = 'public.severity_rankers'::regclass
    ) THEN
        ALTER TABLE public.severity_rankers
            ADD CONSTRAINT severity_rankers_scoring_check
            CHECK (scoring IN ('definitions', 'cvss4_evidence'));
    END IF;
END
$$;
