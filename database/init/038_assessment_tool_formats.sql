-- Widen the deterministic tool-run constraints: the container category and the
-- semgrep, dotnet-vulnerable and checkov input formats.

ALTER TABLE workflows.assessment_tool_runs
    DROP CONSTRAINT IF EXISTS assessment_tool_runs_category_check;

ALTER TABLE workflows.assessment_tool_runs
    ADD CONSTRAINT assessment_tool_runs_category_check
    CHECK (category IN ('sca', 'secrets', 'iac', 'sast', 'container', 'other'));

ALTER TABLE workflows.assessment_tool_runs
    DROP CONSTRAINT IF EXISTS assessment_tool_runs_input_format_check;

ALTER TABLE workflows.assessment_tool_runs
    ADD CONSTRAINT assessment_tool_runs_input_format_check
    CHECK (input_format IN (
        'sarif', 'cyclonedx', 'osv-scanner', 'gitleaks', 'trivy', 'npm-audit',
        'semgrep', 'dotnet-vulnerable', 'checkov'
    ));
