// "New assessment" launch flow: one request creates the member scans (one per
// workflow, all pinned to one resolved commit) and an assessment that waits for
// them (status `waiting_for_scans`, migration 043). The engine promotes it to
// `pending` once every member scan has completed, or to `needs_decision` when a
// member scan failed or was stopped. Group controls (pause, resume, cancel,
// retry a scan, proceed without a scan) are planned here as pure functions; the
// route applies them in one transaction.
//
// The launch record lives in the assessment's `configuration.launch`, so
// assessments created through POST /api/assessments (and assessments 1-3) have
// no launch record and keep their existing behaviour.

import { isFullCommitSha } from './repositoryRefs.js';
import { ValidationError } from './validation.js';

export const LAUNCH_VERSION = 1;
export const MAX_LAUNCH_WORKFLOWS = 20;
export const MAX_DEPLOYMENT_FIELD_CHARS = 2000;
export const EXPOSURE_VALUES = Object.freeze(['internet', 'internal', 'mixed']);
// Structured deployment facts: stored as scan configuration.deployment and
// rendered into the assessment deployment context.
export const DEPLOYMENT_FIELDS = Object.freeze([
  ['exposure', 'Exposure'],
  ['authentication', 'Authentication mechanism'],
  ['data_sensitivity', 'Data sensitivity'],
  ['hosting', 'Hosting'],
  ['trust_boundaries', 'Trust boundaries'],
  ['notes', 'Notes'],
]);
export const PORTFOLIO_WORKFLOW = 'external-flow-analysis';
export const PORTFOLIO_PREFIX = 'security-coverage-';
export const SCAN_JOB_LIMIT_ACTIONS = Object.freeze(['complete', 'stop']);

// Scan statuses as the group sees them.
const SCAN_ACTIVE = new Set(['prewarming_cache', 'running', 'post_processing']);
const SCAN_WAITING = new Set(['queued', 'pending', 'rate_limited']);
const SCAN_BROKEN = new Set(['failed', 'stopped']);
const SCAN_RESUMABLE = new Set(['paused', 'stopped']);

export function isPortfolioWorkflowName(name) {
  return name === PORTFOLIO_WORKFLOW || (typeof name === 'string' && name.startsWith(PORTFOLIO_PREFIX));
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function text(value, { field, label, max, errors }) {
  if (value === undefined || value === null) return '';
  if (typeof value !== 'string') {
    errors.push({ field, message: `${label} must be a string.` });
    return '';
  }
  const trimmed = value.replaceAll('\u0000', '').trim();
  if (trimmed.length > max) {
    errors.push({ field, message: `${label} must be ${max} characters or fewer.` });
    return '';
  }
  return trimmed;
}

/** Validate structured deployment facts. Returns {facts, contextText}; facts holds non-empty fields only. */
export function validateDeploymentFacts(raw, errors = []) {
  const facts = {};
  if (raw === undefined || raw === null) return { facts, contextText: '' };
  if (!isObject(raw)) {
    errors.push({ field: 'deployment', message: 'deployment must be an object.' });
    return { facts, contextText: '' };
  }
  for (const [key, label] of DEPLOYMENT_FIELDS) {
    const value = text(raw[key], { field: `deployment.${key}`, label, max: MAX_DEPLOYMENT_FIELD_CHARS, errors });
    if (!value) continue;
    if (key === 'exposure' && !EXPOSURE_VALUES.includes(value)) {
      errors.push({ field: 'deployment.exposure', message: `Exposure must be one of: ${EXPOSURE_VALUES.join(', ')}.` });
      continue;
    }
    facts[key] = value;
  }
  return { facts, contextText: deploymentContextText(facts) };
}

export function deploymentContextText(facts) {
  return DEPLOYMENT_FIELDS.filter(([key]) => facts[key])
    .map(([key, label]) => `${label}: ${facts[key]}`)
    .join('\n');
}

/** Validate the repository/revision block. Remote targets need a repository and a ref or full commit. */
export function validateLaunchRepository(raw, errors = []) {
  const value = isObject(raw) ? raw : {};
  const kind = value.kind === 'local' ? 'local' : value.kind === undefined || value.kind === 'remote' ? 'remote' : null;
  if (!kind) {
    errors.push({ field: 'repository.kind', message: 'Repository kind must be remote or local.' });
    return null;
  }
  const repository = text(value.repository, {
    field: 'repository.repository',
    label: 'Repository',
    max: 500,
    errors,
  });
  if (!repository) {
    errors.push({ field: 'repository.repository', message: 'A repository is required.' });
    return null;
  }
  if (kind === 'local') return { kind, repository, ref: null, refKind: null, commit: null };
  const ref = text(value.ref, { field: 'repository.ref', label: 'Ref', max: 255, errors }) || 'HEAD';
  const refKind = ['branch', 'tag', 'commit'].includes(value.refKind) ? value.refKind : null;
  const commit = text(value.commit, { field: 'repository.commit', label: 'Commit', max: 64, errors });
  if (commit && !isFullCommitSha(commit)) {
    errors.push({ field: 'repository.commit', message: 'The resolved commit must be a full commit SHA.' });
  }
  return { kind, repository, ref, refKind, commit: commit ? commit.toLowerCase() : null };
}

function positiveIdList(value, field, errors, { min = 1, max = MAX_LAUNCH_WORKFLOWS } = {}) {
  if (!Array.isArray(value) || value.length < min || value.length > max) {
    errors.push({ field, message: `Select between ${min} and ${max} items.` });
    return [];
  }
  const ids = [];
  value.forEach((item, index) => {
    const id = `${item ?? ''}`.trim();
    if (!/^[1-9]\d{0,18}$/.test(id))
      errors.push({ field: `${field}[${index}]`, message: 'Ids must be positive integers.' });
    else if (ids.includes(id)) errors.push({ field: `${field}[${index}]`, message: 'Each item may be listed once.' });
    else ids.push(id);
  });
  return ids;
}

/**
 * Validate the launch-specific part of POST /api/assessments/launch (the assessment
 * fields are validated by validateAssessmentCreate). Pure; throws ValidationError.
 */
export function validateLaunchRequest(rawBody) {
  const body = isObject(rawBody) ? rawBody : {};
  const errors = [];
  const repository = validateLaunchRepository(body.repository, errors);
  const workflowIds = positiveIdList(body.workflowIds, 'workflowIds', errors);
  const { facts, contextText } = validateDeploymentFacts(body.deployment, errors);
  const scan = isObject(body.scan) ? body.scan : {};
  if (!isObject(body.scan)) errors.push({ field: 'scan', message: 'scan settings are required.' });
  const postScriptIds = positiveIdList(scan.postScriptIds ?? [], 'scan.postScriptIds', errors, { max: 20 });
  const agentSkillIds = positiveIdList(scan.agentSkillIds ?? [], 'scan.agentSkillIds', errors, {
    min: 0,
    max: 50,
  });
  const severityRanker = text(scan.severityRanker, {
    field: 'scan.severityRanker',
    label: 'Severity ranker',
    max: 100_000,
    errors,
  });
  if (!severityRanker) errors.push({ field: 'scan.severityRanker', message: 'Severity ranking rules are required.' });
  const repeatRuns = scan.repeatRuns === undefined || scan.repeatRuns === null ? 1 : Number(scan.repeatRuns);
  if (!Number.isSafeInteger(repeatRuns) || repeatRuns < 1 || repeatRuns > 10) {
    errors.push({ field: 'scan.repeatRuns', message: 'Repeat runs must be an integer between 1 and 10.' });
  }
  const jobLimitAction = scan.jobLimitAction ?? 'complete';
  if (!SCAN_JOB_LIMIT_ACTIONS.includes(jobLimitAction)) {
    errors.push({ field: 'scan.jobLimitAction', message: `Job limit action must be one of: complete, stop.` });
  }
  const repoScope =
    text(scan.repoScope, { field: 'scan.repoScope', label: 'Scope', max: 2000, errors }) || 'full repository';
  if (errors.length) throw new ValidationError(errors);
  return {
    repository,
    workflowIds,
    deployment: facts,
    deploymentText: contextText,
    scan: {
      postScriptIds,
      agentSkillIds,
      severityRanker,
      severityRankerMode: typeof scan.severityRankerMode === 'string' ? scan.severityRankerMode : undefined,
      repeatRuns,
      jobLimitAction,
      jobLimit: scan.jobLimit ?? null,
      repoScope,
      extra: isObject(scan.extra) ? scan.extra : {},
      preset: isObject(scan.preset) ? scan.preset : null,
    },
  };
}

/** Assessment deployment context: the structured facts followed by any free text. */
export function combinedDeploymentContext(factsText, freeText) {
  return [factsText, freeText].filter((part) => part && part.trim()).join('\n\n');
}

/** The POST /api/scans body for one member scan. Every scan gets the same repository and commit. */
export function memberScanBody({ launch, workflowId, commit, body }) {
  const { repository, scan, deployment } = launch;
  return {
    workflowId,
    postScriptId: scan.postScriptIds[0],
    agentSkillIds: scan.agentSkillIds,
    repo_kind: repository.kind,
    repo_full: repository.repository,
    ...(repository.kind === 'remote' ? { commit_sha: commit } : {}),
    repo_scope: scan.repoScope,
    dependencies: [],
    configuration: {
      repeat_runs: scan.repeatRuns,
      job_limit_action: scan.jobLimitAction,
      post_script_ids: scan.postScriptIds,
      agent_skill_ids: scan.agentSkillIds,
      ...(Object.keys(deployment).length ? { deployment } : {}),
    },
    model: body.model,
    model_provider: body.model_provider ?? body.modelProvider,
    harness: body.harness,
    thinking_effort: body.thinking_effort ?? body.thinkingEffort,
    codex_access_program: body.codex_access_program ?? body.codexAccessProgram ?? null,
    severity_ranker: scan.severityRanker,
    ...(scan.severityRankerMode ? { severity_ranker_mode: scan.severityRankerMode } : {}),
    extra: scan.extra,
    jobLimit: scan.jobLimit,
  };
}

/** The `configuration.launch` record stored on the assessment. */
export function launchRecord({ launch, commit, workflows, scans }) {
  return {
    version: LAUNCH_VERSION,
    revision: {
      kind: launch.repository.kind,
      repository: launch.repository.repository,
      ref: launch.repository.ref,
      ref_kind: launch.repository.refKind,
      commit: launch.repository.kind === 'remote' ? commit : null,
    },
    workflows: scans.map((scan, index) => ({
      scan_id: scan.id.toString(),
      workflow_id: workflows[index].id.toString(),
      workflow_name: workflows[index].name,
    })),
    excluded: [],
    deployment: launch.deployment,
    scan_settings: {
      post_script_ids: launch.scan.postScriptIds,
      agent_skill_ids: launch.scan.agentSkillIds,
      repeat_runs: launch.scan.repeatRuns,
      job_limit_action: launch.scan.jobLimitAction,
      job_limit: launch.scan.jobLimit,
      preset: launch.scan.preset,
    },
  };
}

/** The launch record of a stored configuration, or null (API-created and older assessments). */
export function storedLaunch(configuration) {
  const launch = isObject(configuration) ? configuration.launch : null;
  return isObject(launch) && launch.version === LAUNCH_VERSION ? launch : null;
}

export const RELAUNCH_SUFFIX = ' (relaunch)';
export const PREFERRED_RELAUNCH_ACCESS_PROGRAM = 'daybreak_blue';

/** Default relaunch name: the original name plus " (relaunch)", shortened to fit `max`. */
export function relaunchName(name, max = 200) {
  const base = String(name ?? '').trim() || 'Assessment';
  return `${base.slice(0, Math.max(0, max - RELAUNCH_SUFFIX.length)).trimEnd()}${RELAUNCH_SUFFIX}`;
}

/**
 * Access program for a relaunch: the one the request names (even empty, which means
 * standard); else the original's; else Daybreak Blue when the catalog offers it for
 * the model; else none. prepareLaunch validates the result against the catalog.
 */
export function relaunchAccessProgram({ body, stored, offered = [] }) {
  if (isObject(body) && Object.prototype.hasOwnProperty.call(body, 'codex_access_program'))
    return body.codex_access_program;
  if (isObject(body) && Object.prototype.hasOwnProperty.call(body, 'codexAccessProgram'))
    return body.codexAccessProgram;
  if (stored) return stored;
  return offered.includes(PREFERRED_RELAUNCH_ACCESS_PROGRAM) ? PREFERRED_RELAUNCH_ACCESS_PROGRAM : null;
}

/** The free-text part of a stored deployment context (launches prepend the structured facts). */
function freeDeploymentContext(stored, facts) {
  const value = typeof stored === 'string' ? stored : '';
  const factsText = deploymentContextText(isObject(facts) ? facts : {});
  if (!factsText) return value;
  return value.startsWith(factsText) ? value.slice(factsText.length).trim() : value;
}

/**
 * POST /api/assessments/launch body that repeats a launched assessment: same pinned
 * revision, workflows, deployment facts, scan settings, model and assessment settings.
 * `scan` is one of its member scans (the ranker rules, scope and extra values are
 * stored there). Pure; returns null when the assessment has no launch record.
 */
export function relaunchBody({ assessment, scan, name, codexAccessProgram }) {
  const configuration = isObject(assessment.configuration) ? assessment.configuration : {};
  const launch = storedLaunch(configuration);
  if (!launch) return null;
  const revision = isObject(launch.revision) ? launch.revision : {};
  const settings = isObject(launch.scan_settings) ? launch.scan_settings : {};
  const remote = revision.kind !== 'local';
  return {
    name: name ?? relaunchName(assessment.name),
    asvsLevel: assessment.asvsLevel,
    model: assessment.model,
    model_provider: assessment.modelProvider,
    harness: assessment.harness,
    thinking_effort: assessment.thinkingEffort,
    codex_access_program: codexAccessProgram ?? null,
    severityRankerId: configuration.severity_ranker_id ?? null,
    jobLimit: configuration.job_limit ?? null,
    stages: isObject(configuration.stages) ? configuration.stages : null,
    attackerModel: configuration.attacker_model ?? '',
    deploymentContext: freeDeploymentContext(configuration.deployment_context, launch.deployment),
    deployment: isObject(launch.deployment) ? launch.deployment : {},
    repository: remote
      ? {
          kind: 'remote',
          repository: revision.repository,
          ref: revision.ref,
          refKind: revision.ref_kind,
          // The immutable revision: the stored commit is reused, the ref is never resolved again.
          commit: revision.commit,
        }
      : { kind: 'local', repository: revision.repository },
    workflowIds: (Array.isArray(launch.workflows) ? launch.workflows : [])
      .filter(isObject)
      .map((item) => String(item.workflow_id)),
    scan: {
      postScriptIds: settings.post_script_ids ?? [],
      agentSkillIds: settings.agent_skill_ids ?? [],
      severityRanker: scan?.severityRanker ?? '',
      ...(scan?.severityRankerMode ? { severityRankerMode: scan.severityRankerMode } : {}),
      repeatRuns: settings.repeat_runs ?? 1,
      jobLimitAction: settings.job_limit_action ?? 'complete',
      jobLimit: settings.job_limit ?? null,
      repoScope: scan?.repoScope,
      extra: isObject(scan?.extra) ? scan.extra : {},
      preset: isObject(settings.preset) ? settings.preset : null,
    },
  };
}

/** API view of a launch record (ids as strings, camelCase), or null. */
export function launchView(configuration) {
  const launch = storedLaunch(configuration);
  if (!launch) return null;
  const revision = isObject(launch.revision) ? launch.revision : {};
  const list = (value) => (Array.isArray(value) ? value.filter(isObject) : []);
  const settings = isObject(launch.scan_settings) ? launch.scan_settings : {};
  return {
    revision: {
      kind: revision.kind === 'local' ? 'local' : 'remote',
      repository: typeof revision.repository === 'string' ? revision.repository : null,
      ref: typeof revision.ref === 'string' ? revision.ref : null,
      refKind: typeof revision.ref_kind === 'string' ? revision.ref_kind : null,
      commit: typeof revision.commit === 'string' ? revision.commit : null,
    },
    workflows: list(launch.workflows).map((item) => ({
      scanId: item.scan_id == null ? null : String(item.scan_id),
      workflowId: item.workflow_id == null ? null : String(item.workflow_id),
      workflowName: typeof item.workflow_name === 'string' ? item.workflow_name : null,
    })),
    excluded: list(launch.excluded).map((item) => ({
      scanId: item.scan_id == null ? null : String(item.scan_id),
      workflowName: typeof item.workflow === 'string' ? item.workflow : null,
      scanStatus: typeof item.scan_status === 'string' ? item.scan_status : null,
    })),
    deployment: isObject(launch.deployment) ? launch.deployment : {},
    scanSettings: {
      repeatRuns: settings.repeat_runs ?? null,
      jobLimitAction: settings.job_limit_action ?? null,
      jobLimit: settings.job_limit ?? null,
      preset: isObject(settings.preset) ? settings.preset : null,
    },
  };
}

function conflict(error) {
  return { kind: 'conflict', error };
}

/**
 * Plan a group action. Pure. `assessment` is the locked row, `scans` its member
 * scans ({id, status}), `jobCount` its assessment job count. Returns
 * {kind: 'ok', assessment: data, scans: [{id, status}]} or {kind: 'conflict', error}
 * or {kind: 'delegate', status} (an ordinary status change for the assessment stage).
 */
export function planLaunchAction({ assessment, scans, jobCount, action, scanId = null }) {
  const launch = storedLaunch(assessment.configuration);
  const status = assessment.status;
  const scanning = launch && jobCount === 0 && ['waiting_for_scans', 'needs_decision', 'stopped'].includes(status);
  const byId = new Map(scans.map((scan) => [scan.id.toString(), scan]));

  if (action === 'pause') {
    if (status === 'waiting_for_scans' || status === 'needs_decision') {
      return {
        kind: 'ok',
        assessment: { status: 'stopped', error: 'Paused by the operator.' },
        scans: scans
          .filter((scan) => SCAN_ACTIVE.has(scan.status) || SCAN_WAITING.has(scan.status))
          // A running scan pauses (completed work is kept); a scan that has not started is stopped.
          .map((scan) => ({ id: scan.id, status: SCAN_ACTIVE.has(scan.status) ? 'paused' : 'stopped' })),
      };
    }
    if (status === 'pending' || status === 'running') return { kind: 'delegate', status: 'stopped' };
    return conflict(`Cannot pause a ${status} assessment.`);
  }

  if (action === 'resume') {
    if (status === 'stopped' && scanning) {
      return {
        kind: 'ok',
        assessment: { status: 'waiting_for_scans', error: null },
        scans: scans
          .filter((scan) => SCAN_RESUMABLE.has(scan.status))
          .map((scan) => ({ id: scan.id, status: 'pending' })),
      };
    }
    if (status === 'stopped' || status === 'failed') return { kind: 'delegate', status: 'pending' };
    return conflict(`Cannot resume a ${status} assessment.`);
  }

  if (action === 'cancel') {
    if (['completed', 'failed'].includes(status)) return conflict(`Cannot cancel a ${status} assessment.`);
    return {
      kind: 'ok',
      assessment: { status: 'stopped', error: 'Cancelled by the operator.' },
      scans: scans
        .filter((scan) => SCAN_ACTIVE.has(scan.status) || SCAN_WAITING.has(scan.status) || scan.status === 'paused')
        .map((scan) => ({ id: scan.id, status: 'stopped' })),
    };
  }

  if (action === 'retry_scan' || action === 'proceed_without') {
    if (!launch) return conflict('Only assessments launched with their scans have member scan decisions.');
    if (status !== 'needs_decision') return conflict('The assessment is not waiting for a decision.');
    const key = scanId === null ? '' : String(scanId);
    if (!(assessment.scanIds || []).some((id) => id.toString() === key)) {
      return conflict('The scan is not a member of this assessment.');
    }
    const scan = byId.get(key);
    if (action === 'retry_scan') {
      if (!scan || !SCAN_BROKEN.has(scan.status))
        return conflict('Only a failed or stopped member scan can be retried.');
      return {
        kind: 'ok',
        assessment: { status: 'waiting_for_scans', error: null },
        scans: [{ id: scan.id, status: 'pending' }],
      };
    }
    if (scan && !SCAN_BROKEN.has(scan.status)) {
      return conflict('Only a failed, stopped or deleted member scan can be left out.');
    }
    const remaining = (assessment.scanIds || []).filter((id) => id.toString() !== key);
    if (!remaining.length) return conflict('An assessment needs at least one member scan; cancel it instead.');
    const workflow = (Array.isArray(launch.workflows) ? launch.workflows : []).find(
      (item) => isObject(item) && String(item.scan_id) === key
    );
    const excluded = [
      ...(Array.isArray(launch.excluded) ? launch.excluded : []),
      { scan_id: key, workflow: workflow?.workflow_name ?? null, scan_status: scan ? scan.status : 'deleted' },
    ];
    return {
      kind: 'ok',
      assessment: {
        status: 'waiting_for_scans',
        error: null,
        scanIds: remaining,
        configuration: { ...assessment.configuration, launch: { ...launch, excluded } },
      },
      scans: [],
    };
  }
  return conflict('Unknown action; use pause, resume, cancel, retry_scan or proceed_without.');
}

/** Validate POST /:id/actions. */
export function validateLaunchAction(rawBody) {
  const body = isObject(rawBody) ? rawBody : {};
  const actions = ['pause', 'resume', 'cancel', 'retry_scan', 'proceed_without'];
  const errors = [];
  if (!actions.includes(body.action)) {
    errors.push({ field: 'action', message: `Action must be one of: ${actions.join(', ')}.` });
  }
  let scanId = null;
  if (body.action === 'retry_scan' || body.action === 'proceed_without') {
    scanId = `${body.scanId ?? ''}`.trim();
    if (!/^[1-9]\d{0,18}$/.test(scanId)) errors.push({ field: 'scanId', message: 'A member scan id is required.' });
  }
  if (errors.length) throw new ValidationError(errors);
  return { action: body.action, scanId };
}

/** Member scan summary for the assessment page (no account or provider error details). */
export function memberView(scan, { excluded = false } = {}) {
  return {
    id: String(scan.id),
    status: scan.status ?? null,
    workflowId: scan.workflowId == null ? null : String(scan.workflowId),
    workflowName: scan.workflowName ?? null,
    commitSha: scan.commitSha ?? null,
    progress: scan.progress ?? null,
    progressLabel: scan.progressLabel ?? null,
    activeJobCount: scan.statusSummary?.activeJobCount ?? 0,
    jobsStarted: scan.jobsStarted ?? 0,
    jobLimit: scan.jobLimit ?? null,
    incompleteUnitCount: Array.isArray(scan.incomplete_units) ? scan.incomplete_units.length : null,
    analysisComplete: typeof scan.analysis_complete === 'boolean' ? scan.analysis_complete : null,
    excluded,
  };
}
