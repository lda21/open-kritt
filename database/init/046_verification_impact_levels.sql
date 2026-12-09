-- 046_verification_impact_levels.sql
-- The second model's independent opinion on a verified finding's impact level,
-- next to its verdict (045). The level is rated against the same level
-- definitions the assessment's severity ranker uses. The primary finding's
-- impact_level, severity and rank are never written by a verification.
--
-- level_agreement compares the second level with the level the finding had
-- when the run was created (original_impact_level):
--   same | higher | lower, or n/a when either level is missing (an unrated
--   finding, a false_positive without a level, or a missing/invalid answer).
-- level_delta is the signed number of steps on critical > high > medium > low >
-- informational: positive when the second model rates the finding higher.
-- level_issue says why second_impact_level is NULL when the model gave no
-- usable level (the verdict is kept regardless).
--
-- Also keeps report.verifications when another writer (a refresh) replaces the
-- report without it, so the section does not disappear until the engine adds
-- it again.
--
-- Additive and idempotent: every statement can run repeatedly.

ALTER TABLE workflows.assessment_finding_verifications
    ADD COLUMN IF NOT EXISTS second_impact_level text,
    ADD COLUMN IF NOT EXISTS level_rationale text,
    ADD COLUMN IF NOT EXISTS level_agreement text,
    ADD COLUMN IF NOT EXISTS level_delta integer,
    ADD COLUMN IF NOT EXISTS level_issue text;

ALTER TABLE workflows.assessment_finding_verifications
    DROP CONSTRAINT IF EXISTS assessment_finding_verifications_second_level_check;
ALTER TABLE workflows.assessment_finding_verifications
    ADD CONSTRAINT assessment_finding_verifications_second_level_check
    CHECK (second_impact_level IS NULL OR second_impact_level IN ('critical', 'high', 'medium', 'low', 'informational'));

ALTER TABLE workflows.assessment_finding_verifications
    DROP CONSTRAINT IF EXISTS assessment_finding_verifications_level_agreement_check;
ALTER TABLE workflows.assessment_finding_verifications
    ADD CONSTRAINT assessment_finding_verifications_level_agreement_check
    CHECK (level_agreement IS NULL OR level_agreement IN ('same', 'higher', 'lower', 'n/a'));

ALTER TABLE workflows.assessment_finding_verifications
    DROP CONSTRAINT IF EXISTS assessment_finding_verifications_level_delta_check;
ALTER TABLE workflows.assessment_finding_verifications
    ADD CONSTRAINT assessment_finding_verifications_level_delta_check
    CHECK (level_delta IS NULL OR level_delta BETWEEN -4 AND 4);

CREATE INDEX IF NOT EXISTS assessment_finding_verifications_level_agreement_idx
    ON workflows.assessment_finding_verifications USING btree (assessment_id, level_agreement, id);

-- A report replaced without the verifications section keeps the previous one.
CREATE OR REPLACE FUNCTION public.security_assessments_keep_verifications()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.report IS NOT NULL AND jsonb_typeof(NEW.report) = 'object' AND NOT (NEW.report ? 'verifications')
       AND OLD.report IS NOT NULL AND jsonb_typeof(OLD.report) = 'object' AND OLD.report ? 'verifications' THEN
        NEW.report := jsonb_set(NEW.report, ARRAY['verifications'], OLD.report -> 'verifications', true);
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER security_assessments_keep_verifications
    BEFORE UPDATE OF report ON public.security_assessments
    FOR EACH ROW EXECUTE FUNCTION public.security_assessments_keep_verifications();
