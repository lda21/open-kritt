import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import {
  AgreementBadge,
  ResultsTable,
  RunCard,
  VerificationForm,
  VerifyFindingsButton,
} from './AssessmentVerifications.jsx';
import { initialVerificationForm } from '../lib/verifications.js';

const html = (node) => renderToStaticMarkup(<MemoryRouter>{node}</MemoryRouter>);
const noop = () => {};

const RUN = {
  id: '3',
  status: 'running',
  modelProvider: 'claude',
  model: 'second-model',
  accessProgram: null,
  filter: { impactLevels: ['critical', 'high'], verdicts: ['confirmed', 'needs_human'] },
  progress: {
    total: 4,
    open: 1,
    byStatus: { refused: 1 },
    byAgreement: { agree: 1, disagree: 1, inconclusive: 0 },
    byLevelAgreement: { same: 1, higher: 1, lower: 0, 'n/a': 0 },
    levelMatrix: { high: { high: 1, critical: 1 } },
  },
  error: null,
};

describe('AssessmentVerifications', () => {
  it('offers verification only for a completed assessment with a report', () => {
    expect(html(<VerifyFindingsButton assessment={{ status: 'completed', hasReport: true }} />)).toContain(
      'Verify with a second model'
    );
    expect(html(<VerifyFindingsButton assessment={{ status: 'running', hasReport: true }} />)).toBe('');
  });

  it('asks for the provider explicitly', () => {
    const markup = html(
      <VerificationForm
        form={initialVerificationForm()}
        setForm={noop}
        catalog={{ openrouter: { input: 'text', status: 'ready', models: [] } }}
      />
    );
    expect(markup).toContain('Choose a provider…');
    expect(markup).toContain('openrouter');
    expect(markup).toContain('<option value="" selected="">Choose a provider…</option>');
    expect(markup).not.toContain('<option value="openrouter" selected');
  });

  it('shows a run with its progress and a stop action', () => {
    const markup = html(<RunCard run={RUN} onAction={noop} busy={false} />);
    expect(markup).toContain('Run #3');
    expect(markup).toContain('3/4 done · 1 refused');
    expect(markup).toContain('disagree 1');
    expect(markup).toContain('Level: same 1 · higher 1 · lower 0 · n/a 0 · high→critical 1');
    expect(markup).toContain('Stop');
    expect(html(<RunCard run={{ ...RUN, status: 'stopped' }} onAction={noop} />)).toContain('Resume');
  });

  it('shows the second opinion next to the original verdict', () => {
    const markup = html(
      <ResultsTable
        items={[
          {
            id: '1',
            findingId: '11',
            runId: '3',
            originalImpactLevel: 'critical',
            originalVerdict: 'confirmed',
            verdict: 'false_positive',
            agreement: 'disagree',
            majorDisagreement: true,
            status: 'completed',
            secondImpactLevel: 'high',
            levelAgreement: 'lower',
            levelDelta: -1,
            levelRationale: 'Needs an authenticated user.',
            finding: { title: 'SQL injection in item lookup' },
          },
        ]}
      />
    );
    expect(markup).toContain('SQL injection in item lookup');
    expect(markup).toContain('Confirmed');
    expect(markup).toContain('False positive');
    expect(markup).toContain('Disagrees');
    expect(markup).toContain('(major)');
    expect(markup).toContain('Second level');
    expect(markup).toContain('high (lower, -1)');
    expect(markup).toContain('title="Needs an authenticated user."');
    expect(html(<AgreementBadge agreement="inconclusive" />)).toContain('Second model inconclusive');
  });
});
