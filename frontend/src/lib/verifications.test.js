import { describe, expect, it } from 'vitest';
import {
  DEFAULT_LEVELS,
  DEFAULT_VERDICTS,
  initialVerificationForm,
  levelAgreementCounts,
  levelShiftText,
  previewText,
  resultsQuery,
  runProgressText,
  sameAsAssessment,
  secondLevelText,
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

  it('refuses the assessment model, also under another access program', () => {
    const same = {
      ...initialVerificationForm(),
      modelProvider: 'codex',
      model: 'primary-model',
      accessProgram: 'daybreak_blue',
    };
    expect(sameAsAssessment(ASSESSMENT, same)).toBe(true);
    expect(verificationFormErrors(same, ASSESSMENT)).toContain(
      'The second model must differ from the assessment model (another access program is not enough).'
    );
    expect(sameAsAssessment(ASSESSMENT, { ...same, accessProgram: 'daybreak_red' })).toBe(true);
    expect(sameAsAssessment(ASSESSMENT, { ...same, model: ' Primary-Model ' })).toBe(true);
    expect(sameAsAssessment(ASSESSMENT, { ...same, modelProvider: 'claude' })).toBe(false);
  });

  it('validates the filter and the job limit', () => {
    const form = { ...initialVerificationForm(), modelProvider: 'claude', model: 'second-model' };
    expect(verificationFormErrors({ ...form, impactLevels: [] }, ASSESSMENT)).toEqual([
      'Choose at least one impact level.',
    ]);
    expect(verificationFormErrors({ ...form, maxJobs: '0' }, ASSESSMENT)[0]).toMatch(/Max jobs/);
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

describe('second impact level', () => {
  it('shows the level opinion and filters results whose level differs', () => {
    expect(
      secondLevelText({ status: 'completed', secondImpactLevel: 'critical', levelAgreement: 'higher', levelDelta: 2 })
    ).toBe('critical (higher, +2)');
    expect(
      secondLevelText({ status: 'completed', secondImpactLevel: 'high', levelAgreement: 'lower', levelDelta: -1 })
    ).toBe('high (lower, -1)');
    expect(
      secondLevelText({ status: 'completed', secondImpactLevel: 'low', levelAgreement: 'same', levelDelta: 0 })
    ).toBe('low');
    expect(secondLevelText({ status: 'completed', secondImpactLevel: null })).toBe('—');
    expect(resultsQuery({ levelDiffersOnly: true }).levelAgreement).toBe('differs');
    expect(resultsQuery({}).levelAgreement).toBeUndefined();
  });

  it('summarizes level agreement and the level changes of a run', () => {
    const run = {
      progress: {
        byLevelAgreement: { same: 2, higher: 1, lower: 1, 'n/a': 3 },
        levelMatrix: { critical: { critical: 2, high: 1 }, medium: { critical: 1 }, high: { none: 3 } },
      },
    };
    expect(levelAgreementCounts(run)).toEqual({ same: 2, higher: 1, lower: 1, 'n/a': 3 });
    expect(levelShiftText(run)).toBe('critical→high 1 · medium→critical 1');
    expect(levelAgreementCounts({})).toEqual({ same: 0, higher: 0, lower: 0, 'n/a': 0 });
  });

  it('allows runs of up to 3000 findings', () => {
    const form = { ...initialVerificationForm(), modelProvider: 'claude', model: 'second-model', maxJobs: '3000' };
    expect(verificationFormErrors(form, ASSESSMENT)).toEqual([]);
    expect(verificationFormErrors({ ...form, maxJobs: '3001' }, ASSESSMENT)[0]).toMatch(/Max jobs/);
  });
});
