import { describe, expect, it } from 'vitest';
import {
  DEFAULT_LEVELS,
  DEFAULT_VERDICTS,
  initialVerificationForm,
  previewText,
  resultsQuery,
  runProgressText,
  sameAsAssessment,
  selectablePrograms,
  selectableProviders,
  toggled,
  VERIFICATION_LEVELS,
  verificationFormErrors,
  verificationRequestBody,
} from './verifications.js';

const ASSESSMENT = {
  id: '8',
  model: 'primary-model',
  modelProvider: 'codex',
  configuration: { codexAccessProgram: 'daybreak_blue' },
};
const CATALOG = {
  codex: {
    input: 'select',
    status: 'ready',
    models: [{ id: 'primary-model', accessPrograms: ['standard', 'daybreak_blue', 'daybreak_red'] }],
  },
  claude: { input: 'select', status: 'ready', models: [{ id: 'second-model' }] },
  openrouter: { input: 'text', status: 'ready', models: [] },
};

describe('verification form', () => {
  it('starts without a provider and with the default filter', () => {
    const form = initialVerificationForm();
    expect(form.modelProvider).toBe('');
    expect(form.impactLevels).toEqual(DEFAULT_LEVELS);
    expect(form.verdicts).toEqual(DEFAULT_VERDICTS);
    expect(verificationFormErrors(form, ASSESSMENT)).toContain('Choose the provider of the second model.');
  });

  it('refuses the assessment model and accepts it with a different access program', () => {
    const same = {
      ...initialVerificationForm(),
      modelProvider: 'codex',
      model: 'primary-model',
      accessProgram: 'daybreak_blue',
    };
    expect(sameAsAssessment(ASSESSMENT, same)).toBe(true);
    expect(verificationFormErrors(same, ASSESSMENT)).toContain(
      'The second model must differ from the assessment model.'
    );
    expect(verificationFormErrors({ ...same, accessProgram: 'daybreak_red' }, ASSESSMENT)).toEqual([]);
  });

  it('validates the filter and the job limit', () => {
    const form = { ...initialVerificationForm(), modelProvider: 'claude', model: 'second-model' };
    expect(verificationFormErrors({ ...form, impactLevels: [] }, ASSESSMENT)).toEqual([
      'Choose at least one impact level.',
    ]);
    expect(verificationFormErrors({ ...form, maxJobs: '1001' }, ASSESSMENT)[0]).toMatch(/Max jobs/);
  });

  it('builds the request with the provider harness, the program only for Codex, and the confirmed count', () => {
    const form = {
      ...initialVerificationForm(),
      modelProvider: 'claude',
      model: 'second-model',
      accessProgram: 'daybreak_blue',
    };
    expect(verificationRequestBody(form, 4)).toEqual({
      modelProvider: 'claude',
      model: 'second-model',
      harness: 'claude-code',
      thinkingEffort: 'high',
      impactLevels: ['critical', 'high'],
      verdicts: DEFAULT_VERDICTS,
      maxJobs: 100,
      confirmCount: 4,
    });
    const codex = verificationRequestBody({ ...form, modelProvider: 'codex', model: 'primary-model' });
    expect(codex.accessProgram).toBe('daybreak_blue');
    expect('confirmCount' in codex).toBe(false);
  });

  it('lists configured providers and the programs of the chosen Codex model', () => {
    expect(selectableProviders(CATALOG)).toEqual(['codex', 'claude', 'openrouter']);
    expect(selectablePrograms(CATALOG, { modelProvider: 'codex', model: 'primary-model' })).toEqual([
      'daybreak_blue',
      'daybreak_red',
    ]);
    expect(selectablePrograms(CATALOG, { modelProvider: 'claude', model: 'second-model' })).toEqual([]);
  });

  it('toggles values in their canonical order', () => {
    expect(toggled(['high'], 'critical', VERIFICATION_LEVELS)).toEqual(['critical', 'high']);
    expect(toggled(['critical', 'high'], 'critical', VERIFICATION_LEVELS)).toEqual(['high']);
  });
});

describe('verification display', () => {
  it('describes the preview count before anything starts', () => {
    expect(previewText({ matched: 4, maxJobs: 100, byLevel: { critical: 2, high: 2 } })).toBe(
      '4 findings will be verified (2 critical, 2 high): one model job each.'
    );
    expect(previewText({ matched: 140, maxJobs: 100, exceedsLimit: true, byLevel: { high: 140 } })).toMatch(
      /more than the limit of 100/
    );
    expect(previewText({ matched: 0, byLevel: {} })).toBe('No finding matches this filter.');
  });

  it('summarizes run progress and builds the disagreement query', () => {
    expect(runProgressText({ progress: { total: 10, open: 3, byStatus: { refused: 1, failed: 0 } } })).toBe(
      '7/10 done · 1 refused'
    );
    expect(resultsQuery({ disagreementsOnly: true })).toEqual({
      runId: undefined,
      agreement: 'disagree',
      page: '1',
      pageSize: '50',
    });
  });
});
