-- 043_assessment_launch_statuses.sql
-- Two assessment statuses for assessments launched together with their member
-- scans (the "New assessment" flow in the web UI):
--   waiting_for_scans  the member scans are still queued or running. The engine
--                      never claims this status; it promotes the row to
--                      `pending` once every member scan is completed, or to
--                      `needs_decision` when a member scan failed, was stopped
--                      or no longer exists.
--   needs_decision     the operator retries the failed scan or proceeds without it.
-- Existing rows keep their status; the engine only claims `pending` and
-- `running` as before. The constraint is only replaced while it lacks the new
-- values. Additive + idempotent.

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'security_assessments_status_check'
          AND conrelid = 'public.security_assessments'::regclass
          AND pg_get_constraintdef(oid) NOT LIKE '%waiting_for_scans%'
    ) THEN
        ALTER TABLE public.security_assessments
            DROP CONSTRAINT security_assessments_status_check;
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'security_assessments_status_check'
          AND conrelid = 'public.security_assessments'::regclass
    ) THEN
        ALTER TABLE public.security_assessments
            ADD CONSTRAINT security_assessments_status_check
            CHECK (status IN ('pending', 'running', 'completed', 'failed', 'stopped',
                              'waiting_for_scans', 'needs_decision'));
    END IF;
END
$$;
