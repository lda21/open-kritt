// Verification runs: independent second opinions on assessment findings.
//
// An operator chooses a second model (provider, model, harness, thinking effort and, for Codex,
// an access program) that differs from the assessment's own, and a filter (impact levels and
// primary verdicts). The run is created with one row per matching canonical finding: targets are
// fixed by finding id at creation, so a refresh of the assessment while the run is active never
// changes them. The engine (engine/open_kritt_engine/assessments/verification_runner.py) runs one
// validation job per row with the assessment's validation prompt and contract, on the same
// workers, account routing and runner isolation, and stores the second opinion on the row only.
// The primary verdicts, severities, ranks, impact levels and report findings are never changed;
// the report gets a separate `verifications` key.
//
// Cost guard: a run verifies at most `maxJobs` findings (hard cap MAX_VERIFICATION_JOBS). A run
// whose filter matches more is refused, and creating a run requires `confirmCount`, the number of
// findings the preview reported, so nothing starts that the operator has not seen counted.
// There is no default provider or model (OpenRouter is used only when selected explicitly).

import { CODEX_ACCESS_PROGRAMS } from './codexAccessProgram.js';
import { ValidationError, validateModelSelection } from './validation.js';

export const VERIFICATION_LEVELS = Object.freeze(['critical', 'high', 'medium', 'low', 'informational', 'unrated']);
export const VERIFICATION_VERDICTS = Object.freeze([
  'confirmed',
  'false_positive',
  'needs_runtime',
  'needs_human',
  'inconclusive',
]);
export const DEFAULT_VERIFICATION_LEVELS = Object.freeze(['critical', 'high']);
export const DEFAULT_VERIFICATION_VERDICTS = Object.freeze([
  'confirmed',
  'needs_human',
  'needs_runtime',
  'inconclusive',
]);
export const DEFAULT_VERIFICATION_MAX_JOBS = 100;
export const MAX_VERIFICATION_JOBS = 3000;
export const VERIFICATION_RUN_STATUSES = Object.freeze(['pending', 'running', 'completed', 'stopped', 'failed']);
export const VERIFICATION_STATUSES = Object.freeze(['pending', 'running', 'completed', 'failed', 'refused', 'skipped']);
export const VERIFICATION_AGREEMENTS = Object.freeze(['agree', 'disagree', 'inconclusive']);
// The second model's impact level against the finding's level when the run was created.
export const VERIFICATION_LEVEL_AGREEMENTS = Object.freeze(['same', 'higher', 'lower', 'n/a']);
// levelAgreement query values: one of the above, or `differs` (higher or lower).
export const LEVEL_AGREEMENT_FILTERS = Object.freeze([...VERIFICATION_LEVEL_AGREEMENTS, 'differs']);
const SECOND_LEVELS = Object.freeze(['critical', 'high', 'medium', 'low', 'informational']);
export const VERIFICATION_RUN_ACTIONS = Object.freeze(['stop', 'resume']);
// Written by the engine into a refused job's error; resuming never resends such a job.
export const VERIFICATION_REFUSAL_MARKER = 'Diagnostic: cyber_safety_blocked';

const ACCESS_PROGRAM_KEYS = ['codexAccessProgram', 'codex_access_program', 'accessProgram', 'access_program'];
const REQUEST_KEYS = new Set([
  'model',
  'modelProvider',
  'model_provider',
  'harness',
  'thinkingEffort',
  'thinking_effort',
  ...ACCESS_PROGRAM_KEYS,
  'impactLevels',
  'impact_levels',
  'verdicts',
  'maxJobs',
  'max_jobs',
  'confirmCount',
  'confirm_count',
]);
const LEVEL_ORDER = Object.fromEntries(VERIFICATION_LEVELS.map((level, index) => [level, index]));

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function pick(body, ...keys) {
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(body, key)) return { present: true, value: body[key] };
  }
  return { present: false, value: undefined };
}

function idString(value) {
  return value === null || value === undefined ? null : value.toString();
}

function listInput(body, keys, { field, allowed, fallback, errors }) {
  const input = pick(body, ...keys);
  if (!input.present || input.value === null) return [...fallback];
  if (!Array.isArray(input.value) || input.value.length === 0) {
    errors.push({ field, message: `${field} must be a non-empty array of: ${allowed.join(', ')}.` });
    return [];
  }
  const values = [];
  for (const raw of input.value) {
    const value = typeof raw === 'string' ? raw.trim().toLowerCase() : raw;
    if (!allowed.includes(value)) {
      errors.push({ field, message: `Unknown value ${JSON.stringify(raw)}; use ${allowed.join(', ')}.` });
    } else if (!values.includes(value)) {
      values.push(value);
    }
  }
  return values.sort((left, right) => allowed.indexOf(left) - allowed.indexOf(right));
}

function accessProgramInput(body, errors) {
  const input = pick(body, ...ACCESS_PROGRAM_KEYS);
  if (!input.present || input.value === null || input.value === undefined) return null;
  if (typeof input.value !== 'string') {
    errors.push({ field: 'accessProgram', message: 'The access program must be a string.' });
    return null;
  }
  const value = input.value.trim().toLowerCase();
  if (!value || value === 'default' || value === 'provider_default') return null;
  if (!CODEX_ACCESS_PROGRAMS.includes(value)) {
    errors.push({
      field: 'accessProgram',
      message: `The access program must be one of: ${CODEX_ACCESS_PROGRAMS.join(', ')}.`,
    });
    return null;
  }
  return value;
}

/**
 * Validate a preview or create request. Returns {selection, accessProgram, filter, maxJobs,
 * confirmCount}. The provider, model and harness must be given explicitly: unlike scans there
 * is no default provider, so OpenRouter is only used when it is selected.
 */
export function validateVerificationRequest(rawBody, { requireConfirmCount = false } = {}) {
  const body = isObject(rawBody) ? rawBody : {};
  const errors = [];
  for (const key of Object.keys(body)) {
    if (!REQUEST_KEYS.has(key)) errors.push({ field: key, message: 'Unknown field.' });
  }
  const provider = pick(body, 'modelProvider', 'model_provider');
  if (!provider.present || typeof provider.value !== 'string' || !provider.value.trim()) {
    errors.push({ field: 'modelProvider', message: 'Choose the model provider of the second model explicitly.' });
  }
  let selection = null;
  try {
    selection = validateModelSelection({
      model: body.model,
      model_provider: provider.value,
      harness: body.harness,
      thinking_effort: body.thinkingEffort ?? body.thinking_effort,
    });
  } catch (error) {
    if (!(error instanceof ValidationError)) throw error;
    errors.push(...error.errors);
  }
  const accessProgram = accessProgramInput(body, errors);
  if (accessProgram && selection && (selection.modelProvider !== 'codex' || selection.harness !== 'codex')) {
    errors.push({
      field: 'accessProgram',
      message: 'Access programs can only be used with the Codex provider and harness.',
    });
  }
  const filter = {
    impactLevels: listInput(body, ['impactLevels', 'impact_levels'], {
      field: 'impactLevels',
      allowed: VERIFICATION_LEVELS,
      fallback: DEFAULT_VERIFICATION_LEVELS,
      errors,
    }),
    verdicts: listInput(body, ['verdicts'], {
      field: 'verdicts',
      allowed: VERIFICATION_VERDICTS,
      fallback: DEFAULT_VERIFICATION_VERDICTS,
      errors,
    }),
  };
  const limitInput = pick(body, 'maxJobs', 'max_jobs');
  let maxJobs = DEFAULT_VERIFICATION_MAX_JOBS;
  if (limitInput.present && limitInput.value !== null) {
    const value = Number(limitInput.value);
    if (!Number.isSafeInteger(value) || value < 1 || value > MAX_VERIFICATION_JOBS) {
      errors.push({ field: 'maxJobs', message: `maxJobs must be a whole number from 1 to ${MAX_VERIFICATION_JOBS}.` });
    } else {
      maxJobs = value;
    }
  }
  const confirmInput = pick(body, 'confirmCount', 'confirm_count');
  let confirmCount = null;
  if (confirmInput.present && confirmInput.value !== null) {
    const value = Number(confirmInput.value);
    if (!Number.isSafeInteger(value) || value < 0) {
      errors.push({ field: 'confirmCount', message: 'confirmCount must be a whole number.' });
    } else {
      confirmCount = value;
    }
  } else if (requireConfirmCount) {
    errors.push({
      field: 'confirmCount',
      message: 'Preview the run first and pass the number of findings it will verify as confirmCount.',
    });
  }
  if (errors.length) throw new ValidationError(errors);
  return { selection, accessProgram, filter, maxJobs, confirmCount };
}

/** The assessment's own model selection, for the "different model" check. */
export function primarySelection(assessment, storedProgram) {
  return {
    model: assessment.model ?? null,
    modelProvider: assessment.modelProvider ?? null,
    accessProgram: storedProgram ?? null,
  };
}

function normalizedModelId(value) {
  return String(value ?? '')
    .trim()
    .toLowerCase();
}

/**
 * Whether the requested second model is the assessment's own. The provider or the model must
 * differ: the same model under another access program is not an independent opinion.
 */
export function sameAsPrimary(primary, { selection }) {
  return (
    normalizedModelId(primary.modelProvider) === normalizedModelId(selection.modelProvider) &&
    normalizedModelId(primary.model) === normalizedModelId(selection.model)
  );
}

/**
 * Prisma `where` for the targets of a run: canonical findings of the assessment whose impact
 * level (`unrated` = none) and primary verdict are in the filter. Mirrors TARGETS_SQL in
 * engine/open_kritt_engine/assessments/verification_store.py.
 */
export function targetWhere(assessmentId, filter) {
  const levels = filter.impactLevels.filter((level) => level !== 'unrated');
  const levelClauses = [];
  if (levels.length) levelClauses.push({ impactLevel: { in: levels } });
  if (filter.impactLevels.includes('unrated')) levelClauses.push({ impactLevel: null });
  return {
    assessmentId,
    AND: [
      { OR: [{ isCanonical: true }, { isCanonical: null }] },
      { validationVerdict: { in: [...filter.verdicts] } },
      { OR: levelClauses.length ? levelClauses : [{ id: { lt: 0n } }] },
    ],
  };
}

export const TARGET_SELECT = Object.freeze({
  id: true,
  validationVerdict: true,
  impactLevel: true,
  cwe: true,
  rank: true,
});

/** Targets in report order: impact level, rank, id. */
export function orderTargets(rows) {
  return [...rows].sort((left, right) => {
    const levelDiff =
      (LEVEL_ORDER[left.impactLevel ?? 'unrated'] ?? 99) - (LEVEL_ORDER[right.impactLevel ?? 'unrated'] ?? 99);
    if (levelDiff) return levelDiff;
    const leftRank = left.rank ?? Number.MAX_SAFE_INTEGER;
    const rightRank = right.rank ?? Number.MAX_SAFE_INTEGER;
    if (leftRank !== rightRank) return leftRank - rightRank;
    return left.id < right.id ? -1 : left.id > right.id ? 1 : 0;
  });
}

/** What a run with this request would verify: the count shown before anything starts. */
export function verificationPreview({ assessment, request, targets }) {
  const byLevel = {};
  const byVerdict = {};
  for (const target of targets) {
    const level = target.impactLevel ?? 'unrated';
    byLevel[level] = (byLevel[level] ?? 0) + 1;
    byVerdict[target.validationVerdict] = (byVerdict[target.validationVerdict] ?? 0) + 1;
  }
  const exceedsLimit = targets.length > request.maxJobs;
  return {
    assessmentId: idString(assessment.id),
    selection: { ...request.selection, accessProgram: request.accessProgram },
    filter: request.filter,
    maxJobs: request.maxJobs,
    matched: targets.length,
    willVerify: exceedsLimit ? 0 : targets.length,
    exceedsLimit,
    byLevel,
    byVerdict,
    findingIds: targets.map((target) => idString(target.id)),
  };
}

/**
 * Decide whether a run can be created. Returns {kind: 'ok'} or {kind: 'conflict', error, preview}.
 */
export function planVerificationRun({ assessment, primary, request, targets }) {
  const preview = verificationPreview({ assessment, request, targets });
  if (assessment.status !== 'completed') {
    return {
      kind: 'conflict',
      error: `Only a completed assessment can be verified (this one is ${assessment.status}).`,
      preview,
    };
  }
  if (sameAsPrimary(primary, request)) {
    return {
      kind: 'conflict',
      error:
        'Choose a second model that differs from the assessment model (provider or model; another access program is not enough).',
      preview,
    };
  }
  if (!targets.length) return { kind: 'conflict', error: 'No finding matches the filter.', preview };
  if (preview.exceedsLimit) {
    return {
      kind: 'conflict',
      error: `${targets.length} findings match, more than the run may verify (${request.maxJobs}). Narrow the filter or raise maxJobs (at most ${MAX_VERIFICATION_JOBS}).`,
      preview,
    };
  }
  if (request.confirmCount !== targets.length) {
    return {
      kind: 'conflict',
      error: `The run would verify ${targets.length} findings, not the confirmed ${request.confirmCount}. Preview again.`,
      preview,
    };
  }
  return { kind: 'ok', preview };
}

export function runCreateData({ assessment, request, targets }) {
  return {
    assessmentId: assessment.id,
    status: 'pending',
    model: request.selection.model,
    modelProvider: request.selection.modelProvider,
    harness: request.selection.harness,
    thinkingEffort: request.selection.thinkingEffort,
    accessProgram: request.accessProgram,
    filter: { impact_levels: request.filter.impactLevels, verdicts: request.filter.verdicts },
    maxJobs: request.maxJobs,
    plannedCount: targets.length,
  };
}

export function verificationRowsData({ run, targets }) {
  return targets.map((target) => ({
    runId: run.id,
    assessmentId: run.assessmentId,
    findingId: target.id,
    provider: run.modelProvider,
    model: run.model,
    accessProgram: run.accessProgram,
    originalVerdict: target.validationVerdict ?? null,
    originalImpactLevel: target.impactLevel ?? null,
    originalCwe: target.cwe ?? null,
  }));
}

export function validateRunAction(rawBody) {
  const body = isObject(rawBody) ? rawBody : {};
  if (!VERIFICATION_RUN_ACTIONS.includes(body.action)) {
    throw new ValidationError([
      { field: 'action', message: `action must be one of: ${VERIFICATION_RUN_ACTIONS.join(', ')}.` },
    ]);
  }
  return { action: body.action };
}

/** Status change for a run action, or a conflict. */
export function planRunAction(run, action) {
  if (action === 'stop') {
    if (!['pending', 'running'].includes(run.status)) {
      return { kind: 'conflict', error: `Cannot stop a ${run.status} verification run.` };
    }
    return { kind: 'ok', status: 'stopped', resetFailed: false };
  }
  if (!['stopped', 'failed'].includes(run.status)) {
    return { kind: 'conflict', error: `Cannot resume a ${run.status} verification run.` };
  }
  return { kind: 'ok', status: 'pending', resetFailed: true };
}

export function parseVerificationQuery(assessmentId, query = {}) {
  const errors = [];
  const where = { assessmentId };
  if (query.runId !== undefined && query.runId !== '') {
    const text = String(query.runId);
    if (!/^[1-9][0-9]{0,18}$/.test(text)) errors.push({ field: 'runId', message: 'runId must be a positive id.' });
    else where.runId = BigInt(text);
  }
  if (query.agreement !== undefined && query.agreement !== '') {
    if (!VERIFICATION_AGREEMENTS.includes(query.agreement)) {
      errors.push({ field: 'agreement', message: `agreement must be one of: ${VERIFICATION_AGREEMENTS.join(', ')}.` });
    } else {
      where.agreement = query.agreement;
    }
  }
  if (query.levelAgreement !== undefined && query.levelAgreement !== '') {
    if (!LEVEL_AGREEMENT_FILTERS.includes(query.levelAgreement)) {
      errors.push({
        field: 'levelAgreement',
        message: `levelAgreement must be one of: ${LEVEL_AGREEMENT_FILTERS.join(', ')}.`,
      });
    } else {
      where.levelAgreement = query.levelAgreement === 'differs' ? { in: ['higher', 'lower'] } : query.levelAgreement;
    }
  }
  if (query.status !== undefined && query.status !== '') {
    if (!VERIFICATION_STATUSES.includes(query.status)) {
      errors.push({ field: 'status', message: `status must be one of: ${VERIFICATION_STATUSES.join(', ')}.` });
    } else {
      where.status = query.status;
    }
  }
  if (query.findingId !== undefined && query.findingId !== '') {
    const text = String(query.findingId);
    if (!/^[1-9][0-9]{0,18}$/.test(text))
      errors.push({ field: 'findingId', message: 'findingId must be a positive id.' });
    else where.findingId = BigInt(text);
  }
  if (errors.length) throw new ValidationError(errors);
  return where;
}

function plainObject(value) {
  return isObject(value) ? value : {};
}

export function serializeVerificationRun(row, extras = {}) {
  const filter = plainObject(row.filter);
  return {
    id: idString(row.id),
    assessmentId: idString(row.assessmentId),
    status: row.status,
    modelProvider: row.modelProvider,
    model: row.model,
    harness: row.harness,
    thinkingEffort: row.thinkingEffort,
    accessProgram: row.accessProgram ?? null,
    filter: {
      impactLevels: Array.isArray(filter.impact_levels) ? filter.impact_levels : [],
      verdicts: Array.isArray(filter.verdicts) ? filter.verdicts : [],
    },
    maxJobs: row.maxJobs,
    plannedCount: row.plannedCount ?? 0,
    summary: plainObject(row.summary),
    error: row.error ?? null,
    createdAt: row.createdAt ?? null,
    updatedAt: row.updatedAt ?? null,
    startedAt: row.startedAt ?? null,
    completedAt: row.completedAt ?? null,
    ...extras,
  };
}

/**
 * Live counts for a run from a groupBy over (status, agreement, originalImpactLevel,
 * secondImpactLevel, levelAgreement). Level counts cover completed jobs:
 * `byLevelAgreement` (same/higher/lower/n/a) and `levelMatrix`, original level ->
 * second level (`unrated` / `none` when a level is missing) -> count.
 */
export function runProgress(groups = []) {
  const byStatus = Object.fromEntries(VERIFICATION_STATUSES.map((status) => [status, 0]));
  const byAgreement = Object.fromEntries(VERIFICATION_AGREEMENTS.map((agreement) => [agreement, 0]));
  const byLevelAgreement = Object.fromEntries(VERIFICATION_LEVEL_AGREEMENTS.map((value) => [value, 0]));
  const levelMatrix = {};
  let total = 0;
  for (const group of groups) {
    const count = group._count?._all ?? 0;
    total += count;
    if (group.status in byStatus) byStatus[group.status] += count;
    if (group.status !== 'completed') continue;
    if (group.agreement in byAgreement) byAgreement[group.agreement] += count;
    if ('levelAgreement' in group) {
      const value = group.levelAgreement in byLevelAgreement ? group.levelAgreement : 'n/a';
      byLevelAgreement[value] += count;
      const original = group.originalImpactLevel || 'unrated';
      const second = SECOND_LEVELS.includes(group.secondImpactLevel) ? group.secondImpactLevel : 'none';
      levelMatrix[original] ??= {};
      levelMatrix[original][second] = (levelMatrix[original][second] ?? 0) + count;
    }
  }
  return {
    total,
    byStatus,
    byAgreement,
    byLevelAgreement,
    levelMatrix,
    open: byStatus.pending + byStatus.running,
  };
}

export function serializeFindingVerification(row, { detail = false, finding = null } = {}) {
  const validation = plainObject(row.validation);
  const out = {
    id: idString(row.id),
    runId: idString(row.runId),
    assessmentId: idString(row.assessmentId),
    findingId: idString(row.findingId),
    provider: row.provider,
    model: row.model,
    accessProgram: row.accessProgram ?? null,
    originalVerdict: row.originalVerdict ?? null,
    originalImpactLevel: row.originalImpactLevel ?? null,
    originalCwe: row.originalCwe ?? null,
    status: row.status,
    verdict: row.verdict ?? null,
    agreement: row.agreement ?? null,
    majorDisagreement:
      row.agreement === 'disagree' && (row.originalVerdict === 'false_positive') !== (row.verdict === 'false_positive'),
    secondImpactLevel: row.secondImpactLevel ?? null,
    levelAgreement: row.levelAgreement ?? null,
    levelDelta: row.levelDelta ?? null,
    levelRationale: row.levelRationale ?? null,
    levelIssue: row.levelIssue ?? null,
    verdictReason: validation.verdict_reason ?? null,
    verdictReasoning: validation.verdict_reasoning ?? null,
    secondCwe: validation.cwe ?? null,
    attempts: row.attempts ?? 0,
    availableAt: row.availableAt ?? null,
    rateLimitDeferrals: row.rateLimitDeferrals ?? 0,
    error: row.error ?? null,
    runTimeMs: row.runTimeMs === null || row.runTimeMs === undefined ? null : Number(row.runTimeMs),
    startedAt: row.startedAt ?? null,
    finishedAt: row.finishedAt ?? null,
  };
  if (finding) {
    out.finding = {
      title: typeof finding.finding?.title === 'string' ? finding.finding.title : null,
      impactLevel: finding.impactLevel ?? null,
      validationVerdict: finding.validationVerdict ?? null,
      rank: finding.rank ?? null,
    };
  }
  if (detail) {
    out.validation = isObject(row.validation) ? row.validation : null;
    out.promptSha256 = row.promptSha256 ?? null;
    out.promptFilled = row.promptFilled ?? null;
    out.rawTokenUsage = isObject(row.rawTokenUsage) ? row.rawTokenUsage : null;
  }
  return out;
}
