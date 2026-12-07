-- Add a minimal, technology- and programme-neutral post-script for internal security
-- assessments. It needs no build, no Git history, no web access and no bounty programme.
-- The name guard keeps the migration idempotent and preserves scripts users already created.

INSERT INTO public.post_scripts (name, description, content, output_format)
SELECT
    'Triage note',
    'Neutral reviewer note for internal assessments: checks the cited code and flags findings that need human review. No bounty, build, Git history or web access needed.',
    $script$
You are reviewing one finding from an internal security assessment of {{repo_full}} at revision {{commit_sha}} (scope: {{repo_scope}}). The source is checked out at {{workspace_root}}. Use only the repository and the finding inputs below; do not use the web, do not build or run the project, and do not rely on Git history.

Finding:
- Summary: {{summary}}
- Type: {{vulnerability_type}}
- Location: {{file_path}}:{{line}}
- Explanation: {{explanation}}
- Trigger flow: {{trigger_flow}}

Runtime configuration supplied by the operator (deployment facts, if any):
```json
{{configuration}}
```

Open the cited location and the code it depends on, then write a short, factual note for the reviewer:
1. Whether the cited code exists and behaves as the finding describes, with the file and line you checked.
2. Preconditions or deployment assumptions the finding depends on (for example a setting, environment, role or feature flag), and whether the repository or the supplied configuration confirms them.
3. Anything that limits or widens the impact, such as a guard elsewhere, dead code, test-only or development-only code, or a shared component used by several applications.

Do not assign rewards, bounty severities or payout likelihood. Do not speculate beyond what the code shows; say what could not be determined. Never copy a secret value into the note; cite its file, line and key name only.

Set `_chip_needs_review` to true when the finding could not be confirmed from the code, depends on an unconfirmed assumption, or the evidence is incomplete; otherwise false.
$script$,
    '{"_chip_needs_review":"boolean","note":"string"}'
WHERE NOT EXISTS (SELECT 1 FROM public.post_scripts WHERE name = 'Triage note');
