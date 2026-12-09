// Second opinions on assessment findings (verification runs): pure helpers for the
// assessment page. The backend fixes the targets when a run is created; the engine never
// changes the primary verdicts, so everything here is shown next to them, never instead.

import { modelsForModelProvider } from './modelProviders.js';

export const VERIFICATION_LEVELS = ['critical', 'high', 'medium', 'low', 'informational', 'unrated'];
export const VERIFICATION_VERDICTS = ['confirmed', 'needs_human', 'needs_runtime', 'inconclusive', 'false_positive'];
export const DEFAULT_LEVELS = ['critical', 'high'];
export const DEFAULT_VERDICTS = ['confirmed', 'needs_human', 'needs_runtime', 'inconclusive'];
export const DEFAULT_MAX_JOBS = 100;
export const MAX_JOBS = 3000;
export const PROVIDER_HARNESS = { codex: 'codex', claude: 'claude-code', openrouter: 'claude-code' };

export const AGREEMENT_LABELS = {
  agree: 'Agrees',
  disagree: 'Disagrees',
  inconclusive: 'Second model inconclusive',
};

export const LEVEL_AGREEMENT_LABELS = {
  same: 'Same level',
  higher: 'Rated higher',
  lower: 'Rated lower',
  'n/a': 'No comparison',
};

export const VERDICT_LABELS = {
  confirmed: 'Confirmed',
  false_positive: 'False positive',
  needs_runtime: 'Needs runtime',
  needs_human: 'Needs human',
  inconclusive: 'Inconclusive',
};

export function verdictLabel(verdict) {
  return VERDICT_LABELS[verdict] ?? (verdict ? String(verdict) : '—');
}

/** The form a new verification dialog starts with: no provider (it must be chosen explicitly). */
export function initialVerificationForm() {
  return {
    modelProvider: '',
    model: '',
    thinkingEffort: 'high',
    accessProgram: '',
    impactLevels: [...DEFAULT_LEVELS],
    verdicts: [...DEFAULT_VERDICTS],
    maxJobs: String(DEFAULT_MAX_JOBS),
  };
}

/** Providers the operator may choose: configured ones only, never preselected. */
export function selectableProviders(catalog) {
  return Object.keys(catalog || {});
}

export function selectableModels(catalog, provider) {
  return modelsForModelProvider(catalog, provider);
}

/** Access programs the catalog lists for a Codex model ('' = standard access). */
export function selectablePrograms(catalog, form) {
  if (form.modelProvider !== 'codex' || !form.model) return [];
  const model = modelsForModelProvider(catalog, 'codex').find((item) => item.id === form.model);
  return (model?.accessPrograms || []).filter((program) => program !== 'standard');
}

/** The assessment's own model: same provider and model (another access program is not a second opinion). */
export function sameAsAssessment(assessment, form) {
  const norm = (value) =>
    String(value ?? '')
      .trim()
      .toLowerCase();
  return norm(form.modelProvider) === norm(assessment?.modelProvider) && norm(form.model) === norm(assessment?.model);
}

/** Problems that keep the dialog from previewing, or [] when the request can be sent. */
export function verificationFormErrors(form, assessment) {
  const errors = [];
  if (!form.modelProvider) errors.push('Choose the provider of the second model.');
  if (!form.model.trim()) errors.push('Choose the second model.');
  if (!form.impactLevels.length) errors.push('Choose at least one impact level.');
  if (!form.verdicts.length) errors.push('Choose at least one verdict.');
  const limit = Number(form.maxJobs);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_JOBS) {
    errors.push(`Max jobs must be a whole number from 1 to ${MAX_JOBS}.`);
  }
  if (form.modelProvider && form.model && sameAsAssessment(assessment, form)) {
    errors.push('The second model must differ from the assessment model (another access program is not enough).');
  }
  return errors;
}

export function verificationRequestBody(form, confirmCount) {
  const body = {
    modelProvider: form.modelProvider,
    model: form.model.trim(),
    harness: PROVIDER_HARNESS[form.modelProvider],
    thinkingEffort: form.thinkingEffort,
    impactLevels: [...form.impactLevels],
    verdicts: [...form.verdicts],
    maxJobs: Number(form.maxJobs),
  };
  if (form.modelProvider === 'codex' && form.accessProgram) body.accessProgram = form.accessProgram;
  if (confirmCount !== undefined) body.confirmCount = confirmCount;
  return body;
}

export function toggled(list, value, order) {
  const next = list.includes(value) ? list.filter((item) => item !== value) : [...list, value];
  return order.filter((item) => next.includes(item));
}

export function previewText(preview) {
  if (!preview) return '';
  const levels = Object.entries(preview.byLevel || {})
    .map(([level, count]) => `${count} ${level}`)
    .join(', ');
  if (preview.exceedsLimit) {
    return `${preview.matched} findings match (${levels}), more than the limit of ${preview.maxJobs}. Narrow the filter or raise the limit.`;
  }
  if (!preview.matched) return 'No finding matches this filter.';
  return `${preview.matched} findings will be verified (${levels}): one model job each.`;
}

export function runProgressText(run) {
  const progress = run?.progress;
  if (!progress) return '';
  const done = progress.total - progress.open;
  const parts = [`${done}/${progress.total} done`];
  if (progress.byStatus?.refused) parts.push(`${progress.byStatus.refused} refused`);
  if (progress.byStatus?.failed) parts.push(`${progress.byStatus.failed} failed`);
  return parts.join(' · ');
}

export function agreementCounts(run) {
  return run?.progress?.byAgreement || run?.summary?.by_agreement || { agree: 0, disagree: 0, inconclusive: 0 };
}

export function levelAgreementCounts(run) {
  return (
    run?.progress?.byLevelAgreement || run?.summary?.by_level_agreement || { same: 0, higher: 0, lower: 0, 'n/a': 0 }
  );
}

/** Level changes of a run, e.g. "critical→high 2 · medium→critical 1" (same-level cells left out). */
export function levelShiftText(run) {
  const matrix = run?.progress?.levelMatrix || run?.summary?.level_matrix || {};
  const parts = [];
  for (const [original, seconds] of Object.entries(matrix)) {
    for (const [second, count] of Object.entries(seconds || {})) {
      if (second !== original && second !== 'none' && original !== 'unrated' && count) {
        parts.push(`${original}→${second} ${count}`);
      }
    }
  }
  return parts.join(' · ');
}

/** The second model's level for one result: "high (lower, -1)", or why there is none. */
export function secondLevelText(item) {
  if (!item?.secondImpactLevel) return item?.status === 'completed' ? '—' : '';
  if (item.levelAgreement === 'higher' || item.levelAgreement === 'lower') {
    const delta = item.levelDelta > 0 ? `+${item.levelDelta}` : String(item.levelDelta);
    return `${item.secondImpactLevel} (${item.levelAgreement}, ${delta})`;
  }
  return item.secondImpactLevel;
}

export function isRunActive(run) {
  return run?.status === 'pending' || run?.status === 'running';
}

/** Query for the results list: all, disagreements only, and/or results whose level differs. */
export function resultsQuery({ runId, disagreementsOnly, levelDiffersOnly, page = 1, pageSize = 50 }) {
  return {
    runId: runId || undefined,
    agreement: disagreementsOnly ? 'disagree' : undefined,
    levelAgreement: levelDiffersOnly ? 'differs' : undefined,
    page: String(page),
    pageSize: String(pageSize),
  };
}
