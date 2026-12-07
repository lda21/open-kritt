-- 035_severity_ranker_mode.sql
-- Severity rankers gain a mode that selects the post-processing ranking frame:
--   bug_bounty  the historical bug bounty triager prompt with reward estimates
--               (default; existing rankers and scans keep this behaviour)
--   neutral     an independent application-security assessor prompt that rates
--               vulnerabilities, missing controls, insecure configurations and
--               vulnerable components on one scale, without reward fields
-- Scans store the combined ranker text, not ranker ids, so the mode chosen at
-- scan creation is copied to scans.severity_ranker_mode and read by the engine.
-- Additive + idempotent: columns use ADD COLUMN IF NOT EXISTS and each check
-- constraint is added only when it is absent.

ALTER TABLE public.severity_rankers
    ADD COLUMN IF NOT EXISTS mode text NOT NULL DEFAULT 'bug_bounty';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'severity_rankers_mode_check'
          AND conrelid = 'public.severity_rankers'::regclass
    ) THEN
        ALTER TABLE public.severity_rankers
            ADD CONSTRAINT severity_rankers_mode_check
            CHECK (mode IN ('bug_bounty', 'neutral'));
    END IF;
END
$$;

ALTER TABLE public.scans
    ADD COLUMN IF NOT EXISTS severity_ranker_mode text NOT NULL DEFAULT 'bug_bounty';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'scans_severity_ranker_mode_check'
          AND conrelid = 'public.scans'::regclass
    ) THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT scans_severity_ranker_mode_check
            CHECK (severity_ranker_mode IN ('bug_bounty', 'neutral'));
    END IF;
END
$$;
