import { describe, expect, it } from 'vitest';

import {
  chapterOptions,
  completenessMeta,
  conflictLabel,
  countBy,
  coverageNeedsWarning,
  displayText,
  evidencePath,
  exploitabilityText,
  filterFindings,
  filterRequirements,
  formatDuration,
  humanize,
  isAssessmentActive,
  isReportNotReady,
  jobProgress,
  levelWithBasis,
  modelVerdictDiffers,
  requirementStatusMeta,
  stageLabel,
  surfaceCategoryRows,
  technicalSeverityText,
  unitStatusMeta,
  verdictMeta,
  verdictSections,
  verificationMethodText,
} from './assessments.js';

const findings = [
  { id: 1, title: 'SQL injection', verdict: 'confirmed', impact_level: 'high', cwe: 'CWE-89', location: 'db.js:4' },
  { id: 2, title: 'Verbose errors', verdict: 'false_positive', impact_level: 'low', cwe: 'CWE-209', summary: 'stack' },
];
const requirements = [
  { requirement_id: '1.1.1', chapter_id: 'V1', status: 'pass', text: 'Encode output', needs_runtime: false },
  { requirement_id: '2.1.1', chapter_id: 'V2', status: 'not_tested', text: 'Rate limit', needs_runtime: true },
  {
    requirement_id: '2.1.2',
    chapter_id: 'V2',
    status: 'fail',
    text: 'Lockout',
    mapping_conflicts: [{ finding_id: 3 }],
  },
  { requirement_id: '3.1.1', chapter_id: 'V3', status: 'not_tested', text: 'Review', needs_human: true },
];

describe('assessment helpers', () => {
  it('humanizes and labels values with fallbacks', () => {
    expect(humanize('not_applicable')).toBe('Not applicable');
    expect(humanize(null)).toBe('');
    expect(verdictMeta('confirmed').label).toBe('Confirmed');
    expect(verdictMeta('odd_value').label).toBe('Odd value');
    expect(requirementStatusMeta('pass').label).toBe('Pass');
    expect(requirementStatusMeta(undefined).label).toBe('Unknown');
    expect(stageLabel('validation')).toBe('Validate findings');
    expect(stageLabel('custom_stage')).toBe('Custom stage');
  });

  it('formats durations', () => {
    expect(formatDuration(0)).toBe('—');
    expect(formatDuration('x')).toBe('—');
    expect(formatDuration(42_000)).toBe('42 s');
    expect(formatDuration(125_000)).toBe('2 min');
    expect(formatDuration(3_725_000)).toBe('1 h 2 min');
  });

  it('filters findings by verdict, impact and text', () => {
    expect(filterFindings(findings)).toHaveLength(2);
    expect(filterFindings(findings, { verdict: 'confirmed' }).map((f) => f.id)).toEqual([1]);
    expect(filterFindings(findings, { impact: 'low' }).map((f) => f.id)).toEqual([2]);
    expect(filterFindings(findings, { query: ' cwe-89 ' }).map((f) => f.id)).toEqual([1]);
    expect(filterFindings(findings, { query: 'STACK' }).map((f) => f.id)).toEqual([2]);
    expect(filterFindings(null)).toEqual([]);
  });

  it('filters requirements by status, chapter, follow-up and text', () => {
    expect(filterRequirements(requirements, { status: 'not_tested' })).toHaveLength(2);
    expect(filterRequirements(requirements, { chapter: 'V2' })).toHaveLength(2);
    expect(filterRequirements(requirements, { followUp: 'runtime' }).map((r) => r.requirement_id)).toEqual(['2.1.1']);
    expect(filterRequirements(requirements, { followUp: 'human' }).map((r) => r.requirement_id)).toEqual(['3.1.1']);
    expect(filterRequirements(requirements, { followUp: 'conflict' }).map((r) => r.requirement_id)).toEqual(['2.1.2']);
    expect(filterRequirements(requirements, { query: 'lock' }).map((r) => r.requirement_id)).toEqual(['2.1.2']);
    expect(filterRequirements(requirements, { status: 'not_tested', chapter: 'V3' })).toHaveLength(1);
  });

  it('counts and lists chapters', () => {
    expect(countBy(findings, 'verdict')).toEqual({ confirmed: 1, false_positive: 1 });
    expect(chapterOptions([{ chapter_id: 'V1', chapter_name: 'Encoding' }, { chapter_id: 'V1' }])).toEqual([
      { id: 'V1', name: 'Encoding' },
    ]);
  });

  it('computes job progress from per-stage counts', () => {
    expect(jobProgress([])).toEqual({ total: 0, done: 0, percent: 0 });
    expect(
      jobProgress([
        { jobs: 4, byStatus: { completed: 3, running: 1 } },
        { jobs: 4, byStatus: { pending: 4 } },
      ])
    ).toEqual({ total: 8, done: 3, percent: 38 });
  });

  it('describes evidence items', () => {
    expect(evidencePath({ kind: 'location', path: 'a.js', line_start: 7 })).toBe('a.js:7');
    expect(evidencePath({ kind: 'location', path: 'a.js' })).toBe('a.js');
    expect(evidencePath({ kind: 'search', expectation: 'present', pattern: 'csrf', path_glob: '**/*.js' })).toBe(
      'search present `csrf` in **/*.js'
    );
    expect(evidencePath(null)).toBe('');
  });

  it('renders arbitrary values as text', () => {
    expect(displayText(null)).toBe('');
    expect(displayText(3)).toBe('3');
    expect(displayText({ a: 1 })).toBe('{"a":1}');
    expect(conflictLabel({ finding_id: 3, cwe: 'CWE-89', verdict: 'needs_human' })).toBe(
      'finding #3 CWE-89 (needs human)'
    );
  });

  it('knows when a report can exist and detects 409', () => {
    expect(isAssessmentActive('running')).toBe(true);
    expect(isAssessmentActive('failed')).toBe(false);
    expect(isReportNotReady({ status: 409 })).toBe(true);
    expect(isReportNotReady({ status: 500 })).toBe(false);
  });

  it('builds surface category rows', () => {
    const rows = surfaceCategoryRows({
      by_category: { source: { total: 10, covered: 4, coverage_percent: 40 }, test: { total: 0, covered: 0 } },
      uncovered: { source: ['a.js'] },
      uncovered_counts: { source: 6 },
    });
    expect(rows).toEqual([
      { category: 'source', total: 10, covered: 4, percent: 40, uncovered: ['a.js'], uncoveredCount: 6 },
    ]);
    expect(surfaceCategoryRows(null)).toEqual([]);
  });
});

describe('analysis completeness helpers', () => {
  it('only treats an explicitly complete section as complete', () => {
    expect(coverageNeedsWarning({ status: 'complete' })).toBe(false);
    expect(coverageNeedsWarning({ status: 'incomplete' })).toBe(true);
    expect(coverageNeedsWarning({ status: 'unknown' })).toBe(true);
    expect(coverageNeedsWarning(undefined)).toBe(true);
    expect(completenessMeta('surprise').label).toBe('Unknown');
    expect(completenessMeta('incomplete').color).toBe('var(--fail)');
  });

  it('labels unit statuses', () => {
    expect(unitStatusMeta('refused').label).toBe('Refused by provider');
    expect(unitStatusMeta('not_started').label).toBe('Not started');
    expect(unitStatusMeta('odd_state').label).toBe('Odd state');
  });
});

describe('finding validation and severity helpers', () => {
  it('tolerate missing fields', () => {
    expect(modelVerdictDiffers({ verdict: 'confirmed' })).toBe(null);
    expect(modelVerdictDiffers(null)).toBe(null);
    expect(technicalSeverityText(undefined)).toBe('');
    expect(exploitabilityText(null)).toBe('');
    expect(levelWithBasis(undefined)).toBe('');
    expect(verificationMethodText({})).toBe('');
    expect(verdictSections(undefined)).toEqual([]);
  });

  it('report a model verdict or reason the engine changed', () => {
    expect(modelVerdictDiffers({ verdict: 'confirmed', model_verdict: 'confirmed' })).toBe(null);
    expect(
      modelVerdictDiffers({ verdict: 'inconclusive', model_verdict: 'false_positive', model_verdict_reason: 'x' })
    ).toEqual({ verdict: 'false_positive', reason: 'x' });
    expect(
      modelVerdictDiffers({
        verdict: 'confirmed',
        model_verdict: 'confirmed',
        verdict_reason: 'evidence_verified',
        model_verdict_reason: 'other',
      })
    ).toEqual({ verdict: 'confirmed', reason: 'other' });
  });

  it('word the technical severity from CVSS or the rubric', () => {
    expect(
      technicalSeverityText({ level: 'critical', cvss: { version: '4.0', score: 9.3, severity: 'Critical' } })
    ).toBe('Critical (CVSS 4.0 9.3 Critical)');
    expect(
      technicalSeverityText({
        level: 'medium',
        method: 'rubric',
        cvss_not_applicable: { category: 'missing_control', reason: 'no attack evidenced' },
      })
    ).toBe('Medium (rubric; CVSS not applicable — Missing control: no attack evidenced)');
    expect(technicalSeverityText({ level: 'low', method: 'rubric' })).toBe('Low (rubric)');
  });

  it('filter requirements that require review', () => {
    const rows = [
      { requirement_id: 'a', status: 'not_tested', reason: 'requires_review' },
      { requirement_id: 'b', status: 'not_tested', reason: 'needs_runtime' },
    ];
    expect(filterRequirements(rows, { followUp: 'review' }).map((row) => row.requirement_id)).toEqual(['a']);
    expect(verificationMethodText({ verification_method: 'runtime', method_source: 'model' })).toBe(
      'Runtime (from the model)'
    );
  });
});
