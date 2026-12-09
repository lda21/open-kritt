// Second opinions on assessment findings (verification runs): pure helpers for the
// assessment page. The backend fixes the targets when a run is created; the engine never
// changes the primary verdicts, so everything here is shown next to them, never instead.

import { modelsForModelProvider } from './modelProviders.js';

export const VERIFICATION_LEVELS = ['critical', 'high', 'medium', 'low', 'informational', 'unrated'];
export const VERIFICATION_VERDICTS = ['confirmed', 'needs_human', 'needs_runtime', 'inconclusive', 'false_positive'];
export const DEFAULT_LEVELS = ['critical', 'high'];
export const DEFAULT_VERDICTS = ['confirmed', 'needs_human', 'needs_runtime', 'inconclusive'];
export const DEFAULT_MAX_JOBS = 100;
export const MAX_JOBS = 1000;
export const PROVIDER_HARNESS = { codex: 'codex', claude: 'claude-code', openrouter: 'claude-code' };

export const AGREEMENT_LABELS = {
  agree: 'Agrees',
  disagree: 'Disagrees',
  inconclusive: 'Second model inconclusive',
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

export function sameAsAssessment(assessment, form) {
  const primaryProgram = assessment?.configuration?.codexAccessProgram || '';
  return (
    form.modelProvider === assessment?.modelProvider &&
    form.model === assessment?.model &&
    (form.accessProgram || '') === primaryProgram
  );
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
    errors.push('The second model must differ from the assessment model.');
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

export function isRunActive(run) {
  return run?.status === 'pending' || run?.status === 'running';
}

/** Query for the results list: all, or disagreements only. */
export function resultsQuery({ runId, disagreementsOnly, page = 1, pageSize = 50 }) {
  return {
    runId: runId || undefined,
    agreement: disagreementsOnly ? 'disagree' : undefined,
    page: String(page),
    pageSize: String(pageSize),
  };
}
