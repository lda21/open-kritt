import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';

import {
  AnalysisCompleteness,
  AssuranceCard,
  CompletenessBanner,
  CoverageTab,
  FindingsTab,
  RequirementsTab,
  RunProgress,
  SummaryTab,
} from './AssessmentReport.jsx';
import { AssessmentsEmpty, AssessmentsTable } from '../pages/Assessments.jsx';
import stored from './__fixtures__/assessmentReportV1Production.json';

const report = {
  generated_at: '2026-01-02T03:04:05Z',
  target: { repo_full: 'acme/shop', revision: 'abc123' },
  standard: { name: 'OWASP ASVS', version: '5.0.0', level: 2 },
  model_selection: { model_provider: 'provider-x', model: 'model-y', harness: 'h', thinking_effort: 'high' },
  assurance: {
    established: false,
    statement: 'Comprehensive assurance is NOT established for OWASP ASVS 5.0.0 level 2 on revision abc123.',
    reasons: ['1 applicable requirement(s) are not tested (1 needs runtime verification)'],
    outcome: '1 applicable requirement(s) fail with verified evidence, so the application does not meet level 2.',
    failing_requirements: 1,
    meets_level: false,
  },
  limitations: ['Static analysis of one repository revision.'],
  requirement_counts: {
    total: 3,
    pass: 1,
    fail: 1,
    not_applicable: 0,
    not_tested: 1,
    not_tested_by_reason: { needs_runtime: 1 },
  },
  chapters: [
    { chapter_id: 'V1', chapter_name: 'Encoding', total: 3, pass: 1, fail: 1, not_applicable: 0, not_tested: 1 },
  ],
  member_scans: [{ id: 12, status: 'completed', workflow_names: ['Default'], finding_count: 4 }],
  tool_runs: [
    { id: 1, tool_name: 'semgrep', tool_version: '1.0', category: 'sast', status: 'completed', finding_count: 2 },
  ],
  findings: {
    canonical_count: 2,
    total_count: 3,
    by_verdict: { confirmed: 1, false_positive: 1 },
    items: [
      {
        id: 7,
        rank: 1,
        impact_level: 'high',
        title: '<img src=x onerror=alert(1)>',
        summary: 'User input reaches a query.',
        verdict: 'confirmed',
        verdict_reasoning: 'Reproduced by reading the code path.',
        severity_reasoning: 'Direct data exposure.',
        recommendation: 'Use parameterized queries.',
        location: 'src/db.js:42',
        cwe: 'CWE-89',
        provenance: { workflows: ['Default'], tools: ['semgrep 1.0'], scan_ids: [12] },
        merged_findings: [
          { id: 8, title: 'Duplicate SQLi', source: 'semgrep 1.0', cwe: 'CWE-89', location: 'src/db.js:42' },
        ],
        asvs_requirements: ['1.2.4'],
      },
      { id: 9, rank: 2, impact_level: 'low', title: 'Verbose errors', verdict: 'false_positive', provenance: {} },
    ],
  },
  requirements: [
    {
      requirement_id: '1.2.4',
      chapter_id: 'V1',
      chapter_name: 'Encoding',
      text: 'Use parameterized queries.',
      status: 'fail',
      rationale: 'String concatenation in db.js.',
      evidence: [{ kind: 'location', path: 'src/db.js', line_start: 42, verified: true, description: 'concat' }],
      finding_ids: [7],
      decided_by: 'model+verified-evidence',
      mapping_conflicts: [],
    },
    {
      requirement_id: '1.2.5',
      chapter_id: 'V1',
      text: 'Escape OS commands.',
      status: 'not_tested',
      reason: 'needs_runtime',
      needs_runtime: true,
      evidence: [],
      finding_ids: [],
    },
  ],
  surface: {
    available: true,
    files_total: 10,
    files_covered: 6,
    by_category: { source: { total: 10, covered: 6, coverage_percent: 60 } },
    uncovered: { source: ['src/unused.js'] },
    uncovered_counts: { source: 1 },
  },
  jobs: [
    { stage: 'validation', jobs: 3, model_jobs: 3, by_status: { completed: 3 }, attempts: 3, run_time_ms: 125000 },
  ],
};

const incompleteCoverage = {
  status: 'incomplete',
  statement: 'Analysis coverage is INCOMPLETE: 2 analysis unit(s) of scan(s) #12 failed.',
  requirement_caveat: 'A requirement marked pass or not applicable may depend on scopes that were not analysed.',
  incomplete_scan_ids: [12],
  unknown_scan_ids: [],
  unit_count: 2,
  unit_counts: { failed: 1, refused: 1, not_started: 0 },
  scans: [
    {
      scan_id: 12,
      workflow: 'Default',
      status: 'incomplete',
      signals: ['2 analysis step(s) never completed'],
      unit_counts: { failed: 1, refused: 1, not_started: 0 },
    },
  ],
  units: [
    {
      scan_id: 12,
      unit_id: 'u1',
      scope: 'src/<payments>',
      workflow: 'Default',
      status: 'refused',
      attempts: 1,
      reason: 'blocked',
    },
    {
      scan_id: 12,
      unit_id: 'u2',
      scope: 'src/auth',
      workflow: 'Default',
      status: 'failed',
      attempts: 3,
      reason: 'timeout',
    },
  ],
  units_truncated: false,
};

const html = (node) => renderToStaticMarkup(<MemoryRouter>{node}</MemoryRouter>);

describe('assessment report pieces', () => {
  it('shows a not-established assurance statement prominently', () => {
    const out = html(<AssuranceCard assurance={report.assurance} />);
    expect(out).toContain('ASSURANCE NOT ESTABLISHED');
    expect(out).toContain('NOT established');
    expect(out).toContain('var(--fail)');
    expect(out).toContain('1 needs runtime verification');
    expect(out).toContain('does not meet level 2');
  });

  it('renders the summary tab', () => {
    const out = html(<SummaryTab report={report} assessment={{ startedAt: null, completedAt: null }} />);
    expect(out).toContain('Static analysis of one repository revision.');
    expect(out).toContain('href="/scans/12"');
    expect(out).toContain('semgrep 1.0');
    expect(out).toContain('Confirmed: 1');
    expect(out).toContain('Encoding');
    expect(out).toContain('acme/shop');
  });

  it('warns about incomplete coverage and lists the units not analysed', () => {
    const out = html(<SummaryTab report={{ ...report, analysis_completeness: incompleteCoverage }} assessment={{}} />);
    expect(out).toContain('ANALYSIS COVERAGE INCOMPLETE');
    expect(out).toContain('Analysis coverage is INCOMPLETE');
    expect(out).toContain('Caveat: </strong>A requirement marked pass or not applicable');
    expect(out).toContain('src/&lt;payments&gt;');
    expect(out).not.toContain('<payments>');
    expect(out).toContain('Refused by provider');
    expect(out).toContain('UNITS NOT ANALYSED (2)');
    expect(out).toContain('2 analysis step(s) never completed');
  });

  it('treats a missing or unknown completeness section as not established', () => {
    const missing = html(<SummaryTab report={report} assessment={{}} />);
    expect(missing).toContain('ANALYSIS COVERAGE UNKNOWN');
    expect(missing).toContain('could not be established');
    const unknown = html(
      <CompletenessBanner
        completeness={{ status: 'unknown', statement: 'Analysis coverage could NOT be established for scan(s) #12.' }}
      />
    );
    expect(unknown).toContain('ANALYSIS COVERAGE UNKNOWN');
    expect(unknown).toContain('#12');
  });

  it('shows no warning when every member scan is complete', () => {
    const complete = {
      ...incompleteCoverage,
      status: 'complete',
      statement: 'Every member scan reports that all of its analysis units completed.',
      requirement_caveat: null,
      units: [],
      unit_count: 0,
      scans: [{ ...incompleteCoverage.scans[0], status: 'complete', signals: [] }],
    };
    const out = html(<SummaryTab report={{ ...report, analysis_completeness: complete }} assessment={{}} />);
    expect(out).not.toContain('ANALYSIS COVERAGE');
    expect(out).not.toContain('Caveat');
    expect(out).toContain('Every member scan reports');
    expect(html(<AnalysisCompleteness completeness={complete} />)).not.toContain('UNITS NOT ANALYSED');
  });

  it('renders findings as escaped text and expands a row', () => {
    const collapsed = html(<FindingsTab findings={report.findings} />);
    expect(collapsed).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(collapsed).not.toContain('<img');
    expect(collapsed).not.toContain('Use parameterized queries.');
    const open = html(<FindingsTab findings={report.findings} initialExpanded={[7]} />);
    expect(open).toContain('Use parameterized queries.');
    expect(open).toContain('Direct data exposure.');
    expect(open).toContain('Workflows: Default');
    expect(open).toContain('Duplicate SQLi');
  });

  it('renders requirements and expanded evidence', () => {
    const out = html(<RequirementsTab requirements={report.requirements} initialExpanded={['1.2.4']} />);
    expect(out).toContain('1.2.5');
    expect(out).toContain('src/db.js:42');
    expect(out).toContain('(verified)');
    expect(out).toContain('String concatenation in db.js.');
    expect(out).toContain('#7');
  });

  it('renders coverage and job statistics', () => {
    const out = html(<CoverageTab report={report} />);
    expect(out).toContain('6 of 10 files');
    expect(out).toContain('src/unused.js');
    expect(out).toContain('Validate findings');
    expect(out).toContain('2 min');
  });

  it('explains unavailable surface coverage', () => {
    const out = html(<CoverageTab report={{ ...report, surface: { available: false, reason: 'workspace gone' } }} />);
    expect(out).toContain('not available: workspace gone');
  });

  it('shows progress and the error while no report exists', () => {
    const out = html(
      <RunProgress
        assessment={{
          status: 'failed',
          stage: 'validation',
          error: 'engine exploded',
          counts: { jobs: [{ stage: 'validation', jobs: 4, byStatus: { completed: 1, failed: 1 }, runTimeMs: 0 }] },
        }}
      />
    );
    expect(out).toContain('1 of 4 jobs completed (25%)');
    expect(out).toContain('engine exploded');
    expect(out).toContain('Validate findings');
  });

  it('renders the list table and the empty state', () => {
    const out = html(
      <AssessmentsTable
        items={[
          {
            id: '5',
            name: 'Release audit',
            repoFull: 'acme/shop',
            status: 'completed',
            stage: 'completed',
            scanIds: ['1', '2'],
            model: 'model-y',
            asvsLevel: 2,
            createdAt: null,
            completedAt: null,
          },
        ]}
      />
    );
    expect(out).toContain('href="/assessments/5"');
    expect(out).toContain('Release audit');
    expect(out).toContain('L2');
    expect(html(<AssessmentsEmpty />)).toContain('created through the API');
  });
});

describe('assessment report fields added after the first reports', () => {
  const evidenceFinding = {
    id: 21,
    rank: 1,
    impact_level: 'high',
    title: 'SQL injection in search',
    verdict: 'confirmed',
    verdict_reason: 'evidence_verified',
    nature: 'vulnerability',
    model_verdict: 'confirmed',
    model_verdict_reason: 'evidence_verified',
    location: 'src/search.py:12',
    severity: {
      technical: {
        level: 'high',
        method: 'cvss4',
        cvss: {
          version: '4.0',
          vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N',
          score: 8.7,
          severity: 'High',
        },
        level_change: null,
      },
      exploitability: {
        attacker_position: 'network',
        privileges_required: 'low',
        user_interaction: 'none',
        preconditions: ['a registered account'],
      },
      confidence: { level: 'medium', basis: 'query built from input' },
      business_risk: { level: 'unknown', basis: 'no deployment context was supplied' },
      review: [],
    },
    dedupe: {
      affected_locations: [
        { finding_id: 21, location: 'src/search.py:12', source: 'Entrypoint flows' },
        { finding_id: 22, location: 'src/search.py:13', source: 'semgrep 1.0' },
      ],
      control_gap_group: { id: 'a:gap:21', control: 'parameterised queries', finding_ids: [21, 30] },
      related: [{ finding_id: 31, relation: 'vulnerability_and_advisory', reason: 'same driver' }],
      split_reasons: ['different components'],
      review: true,
    },
  };
  const corrected = {
    id: 23,
    title: 'Hard-coded key',
    verdict: 'inconclusive',
    verdict_reason: 'insufficient_evidence',
    model_verdict: 'false_positive',
    model_verdict_reason: 'not_reachable',
    downgrade_reason: 'the rejection has no verified evidence',
    nature: 'vulnerability',
  };
  const rejected = { id: 24, title: 'Open redirect', verdict: 'false_positive', verdict_reason: 'input_validated' };
  const question = {
    id: 25,
    title: 'Shared records',
    verdict: 'needs_human',
    verdict_reason: 'intent_undocumented',
    intent_question: 'Are records meant to be shared between tenants?',
  };
  const unreachable = { id: 26, title: 'Old parser', verdict: 'confirmed', reachable: 'no', nature: 'vulnerability' };
  const pending = {
    id: 27,
    title: 'Later',
    verdict: 'not_validated',
    not_validated_reason: 'job_limit: limit reached',
  };
  const findings = { items: [evidenceFinding, corrected, rejected, question, unreachable, pending] };

  it('shows the severity dimensions, validation nature and dedupe details of a finding', () => {
    const out = html(<FindingsTab findings={findings} initialExpanded={[21, 23]} />);
    expect(out).toContain('SEVERITY DIMENSIONS');
    expect(out).toContain('High (CVSS 4.0 8.7 High)');
    expect(out).toContain('CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N');
    expect(out).toContain(
      'attacker: Network · privileges: Low · interaction: None · preconditions: a registered account'
    );
    expect(out).toContain('Medium — query built from input');
    expect(out).toContain('Unknown — no deployment context was supplied');
    expect(out).toContain('Nature: Vulnerability · Reason: Evidence verified');
    expect(out).toContain('De-duplication needs review');
    expect(out).toContain('AFFECTED LOCATIONS (2)');
    expect(out).toContain('semgrep 1.0');
    expect(out).toContain('parameterised queries — #21, #30');
    expect(out).toContain('RELATED FINDINGS (1)');
    expect(out).toContain('#31 Vulnerability and advisory');
    // The engine corrected the validator's verdict: both are shown.
    expect(out).toContain('ENGINE CORRECTION');
    expect(out).toContain(
      'The validator answered false positive (not reachable); the engine recorded inconclusive (insufficient evidence): the rejection has no verified evidence'
    );
  });

  it('does not show an engine correction when the model agreed', () => {
    const out = html(<FindingsTab findings={{ items: [evidenceFinding] }} initialExpanded={[21]} />);
    expect(out).not.toContain('ENGINE CORRECTION');
  });

  it('lists rejected, unreachable, reviewer-question and not-validated findings with their reasons', () => {
    const out = html(<FindingsTab findings={findings} />);
    expect(out).toContain('Rejected as false positives (1)');
    expect(out).toContain('#24 Open redirect');
    expect(out).toContain('Input validated');
    expect(out).toContain('Unreachable (1)');
    expect(out).toContain('#26 Old parser');
    expect(out).toContain('Questions for a reviewer (1)');
    expect(out).toContain('Are records meant to be shared between tenants?');
    expect(out).toContain('Inconclusive or runtime-dependent (1)');
    expect(out).toContain('Not validated (1)');
    expect(out).toContain('job_limit: limit reached');
  });

  it('shows requires_review, the verification method and the link policy on requirements', () => {
    const rows = [
      {
        requirement_id: 'V1.2.5',
        chapter_id: 'V1',
        status: 'not_tested',
        reason: 'requires_review',
        verification_method: 'static_analysis',
        method_source: 'engine',
        link_policy: 'asvs-5.0.0-cwe-links/1',
        mapping_conflicts: [{ finding_id: 4, cwe: 'CWE-78', verdict: 'confirmed', mapping: 'cwe' }],
      },
    ];
    const out = html(<RequirementsTab requirements={rows} initialExpanded={['V1.2.5']} />);
    expect(out).toContain('Requires review');
    expect(out).toContain('Static analysis (from the engine)');
    expect(out).toContain('asvs-5.0.0-cwe-links/1');
    expect(out).toContain('finding #4 CWE-78 (confirmed) via CWE link');
    expect(out).toContain('conflict, review');
  });
});

describe('reports stored by the production engine before these fields existed', () => {
  it('render every tab without the new fields', () => {
    const ids = stored.findings.items.map((item) => item.id);
    const requirementIds = stored.requirements.map((row) => row.requirement_id);
    const summary = html(<SummaryTab report={stored} assessment={{}} />);
    const findingsOut = html(<FindingsTab findings={stored.findings} initialExpanded={ids} />);
    const requirementsOut = html(
      <RequirementsTab requirements={stored.requirements} initialExpanded={requirementIds} />
    );
    const coverage = html(<CoverageTab report={stored} />);
    expect(summary).toContain(stored.assurance.statement);
    expect(findingsOut).toContain(stored.findings.items[0].title);
    for (const label of ['SEVERITY DIMENSIONS', 'ENGINE CORRECTION', 'AFFECTED LOCATIONS', 'VALIDATION']) {
      expect(findingsOut).not.toContain(label);
    }
    expect(requirementsOut).toContain(stored.requirements[0].requirement_id);
    expect(requirementsOut).not.toContain('CWE LINK POLICY');
    expect(coverage.length).toBeGreaterThan(0);
  });
});
