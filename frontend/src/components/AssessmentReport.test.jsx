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
