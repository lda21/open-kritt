-- 040_assessment_tool_formats.sql
-- Widen the deterministic tool-run constraints: the container category and the
-- semgrep, dotnet-vulnerable and checkov input formats.
-- Introduced as 038 on feat/deterministic-security-tools and renumbered to 040 so
-- every file number is unique and it runs after 039. The runner (backend
-- prisma/migrate.js, and the Postgres image on a fresh volume) applies every file
-- in filename order on each start and keeps no record of applied files, so the
-- rename needs no bookkeeping. Each constraint is only replaced while it lacks
-- the new values; existing rows stay valid. Additive + idempotent.

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'assessment_tool_runs_category_check'
          AND conrelid = 'workflows.assessment_tool_runs'::regclass
          AND pg_get_constraintdef(oid) NOT LIKE '%container%'
    ) THEN
        ALTER TABLE workflows.assessment_tool_runs
            DROP CONSTRAINT assessment_tool_runs_category_check;
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'assessment_tool_runs_category_check'
          AND conrelid = 'workflows.assessment_tool_runs'::regclass
    ) THEN
        ALTER TABLE workflows.assessment_tool_runs
            ADD CONSTRAINT assessment_tool_runs_category_check
            CHECK (category IN ('sca', 'secrets', 'iac', 'sast', 'container', 'other'));
    END IF;
END
$$;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'assessment_tool_runs_input_format_check'
          AND conrelid = 'workflows.assessment_tool_runs'::regclass
          AND (pg_get_constraintdef(oid) NOT LIKE '%semgrep%'
               OR pg_get_constraintdef(oid) NOT LIKE '%dotnet-vulnerable%'
               OR pg_get_constraintdef(oid) NOT LIKE '%checkov%')
    ) THEN
        ALTER TABLE workflows.assessment_tool_runs
            DROP CONSTRAINT assessment_tool_runs_input_format_check;
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'assessment_tool_runs_input_format_check'
          AND conrelid = 'workflows.assessment_tool_runs'::regclass
    ) THEN
        ALTER TABLE workflows.assessment_tool_runs
            ADD CONSTRAINT assessment_tool_runs_input_format_check
            CHECK (input_format IN (
                'sarif', 'cyclonedx', 'osv-scanner', 'gitleaks', 'trivy', 'npm-audit',
                'semgrep', 'dotnet-vulnerable', 'checkov'
            ));
    END IF;
END
$$;
