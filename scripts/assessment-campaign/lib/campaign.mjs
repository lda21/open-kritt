// The campaign phases. Every phase is idempotent and checkpoints to the state file after each
// API call that creates or changes something, so re-running the same command resumes the
// campaign and never creates a second scan, assessment or tool run for the same unit.
//
//   0 preflight   read-only checks, name resolution, optional estimate
//   1 scans       create the planned scans, at most scans.maxConcurrent at a time
//   2 monitor     poll the scans until each is finished; launch queued ones as slots free
//   3 tools       create the assessment stopped, import deterministic tool output
//   4 assessment  start the assessment and follow it to the end
//   5 export      report, findings, requirements, jobs, usage and the campaign summary
import { randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import path from 'node:path';

import { uploadEntries, manifestEntries } from '../../security-tools/import-tool-results.mjs';
import { ApiError, createApiClient, getAllAuditEvents, getAllPages } from './api.mjs';
import {
  classifyAssessmentFailure,
  classifyScan,
  GRACEFUL_PAUSE_STATUSES,
  refusedUnits,
  STOPPABLE_SCAN_STATUSES,
  sumAuditUsage,
} from './classify.mjs';
import {
  campaignIdentity,
  CampaignConfigError,
  loadCampaign,
  NEUTRAL_PRESET,
  plannedUnits,
  sha256Hex,
} from './config.mjs';
import { createLogger, createRedactor } from './log.mjs';
import { isInside, preflight, PreflightError } from './preflight.mjs';
import {
  acquireLock,
  newState,
  readJsonFile,
  StateError,
  statePaths,
  writeJsonAtomic,
  writeTextAtomic,
} from './state.mjs';
import { buildSummary, renderSummaryMarkdown } from './summary.mjs';

export const EXIT = Object.freeze({
  complete: 0,
  error: 1,
  usage: 2,
  completeWithIncompleteUnits: 3,
  pausedOnLimit: 4,
  stoppedOnPolicyBlock: 5,
  stoppedByOperator: 6,
});

export const PHASES = Object.freeze(['preflight', 'scans', 'monitor', 'tools', 'assessment', 'export']);
const PHASE_PREREQUISITES = Object.freeze({ 1: [0], 2: [0], 3: [0, 2], 4: [0, 3], 5: [0, 4] });

export class CampaignError extends Error {
  constructor(message, exitCode = EXIT.error) {
    super(message);
    this.name = 'CampaignError';
    this.exitCode = exitCode;
  }
}

class CampaignHalt extends Error {
  constructor(exitCode, message) {
    super(message);
    this.name = 'CampaignHalt';
    this.exitCode = exitCode;
  }
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function iso(ms) {
  return new Date(ms).toISOString();
}

function plainScope(scope) {
  return scope.length > 60 ? `${scope.slice(0, 57)}...` : scope;
}

// --------------------------------------------------------------------------------------
// Context

function createContext(options) {
  const now = options.now || (() => Date.now());
  const redactor = options.redactor || createRedactor();
  const token = options.token ?? null;
  if (token) redactor.add(token);
  const log =
    options.log ||
    createLogger({ stdout: options.stdout, jsonStdout: options.jsonStdout, redactor, now: () => new Date(now()) });
  const api = createApiClient({
    baseUrl: options.campaign.api.baseUrl,
    token,
    timeoutMs: options.campaign.api.requestTimeoutMs,
    fetchImpl: options.fetchImpl,
    retryDelayMs: options.retryDelayMs ?? 500,
  });
  return {
    campaign: options.campaign,
    campaignFile: options.campaignFile,
    campaignFileSha256: options.campaignFileSha256,
    paths: statePaths(options.campaign.outputDir),
    api,
    log,
    redactor,
    now,
    sleep: options.sleep || defaultSleep,
    hooks: options.hooks || {},
    state: null,
    pre: null,
    runStartedAt: now(),
  };
}

function save(ctx, checkpoint) {
  ctx.state.updatedAt = iso(ctx.now());
  writeJsonAtomic(ctx.paths.state, ctx.redactor.value(ctx.state, { emails: false }));
  ctx.hooks.onCheckpoint?.(checkpoint, ctx.state);
}

function phaseRecord(ctx, index) {
  const name = PHASES[index];
  ctx.state.phases[name] ||= { status: 'pending', startedAt: null, finishedAt: null, runs: 0 };
  return ctx.state.phases[name];
}

function beginPhase(ctx, index) {
  const record = phaseRecord(ctx, index);
  if (record.status === 'done') return record;
  record.status = 'running';
  record.startedAt ||= iso(ctx.now());
  record.runs += 1;
  ctx.log.info('phase_started', `Phase ${index} (${PHASES[index]}) started`, { phase: index });
  return record;
}

function finishPhase(ctx, index) {
  const record = phaseRecord(ctx, index);
  if (record.status !== 'done') {
    record.status = 'done';
    record.finishedAt = iso(ctx.now());
    ctx.log.info('phase_finished', `Phase ${index} (${PHASES[index]}) finished`, { phase: index });
  }
  save(ctx, `phase-${index}-done`);
}

function phaseDone(ctx, index) {
  return ctx.state.phases[PHASES[index]]?.status === 'done';
}

// --------------------------------------------------------------------------------------
// Phase 1 and 2: scans

function assessmentDisplayName(ctx) {
  return `${ctx.campaign.assessment.name} [campaign ${ctx.state.campaignId}]`;
}

function deploymentText(campaign) {
  if (campaign.context.deploymentText) return campaign.context.deploymentText;
  if (!campaign.context.deployment) return '';
  return Object.entries(campaign.context.deployment)
    .map(([key, value]) => `${key}: ${typeof value === 'string' ? value : JSON.stringify(value)}`)
    .join('\n');
}

export function scanRequestBody(ctx, unit) {
  const { campaign, pre, state } = ctx;
  const sca = pre.sca && campaign.scans.scaWorkflows.includes(unit.workflow) ? pre.sca.configuration : {};
  const configuration = {
    ...sca,
    repeat_runs: NEUTRAL_PRESET.repeatRuns,
    job_limit_action: NEUTRAL_PRESET.jobLimitAction,
    source_revision: {
      commit: pre.revision.commit,
      ...(pre.revision.tree ? { tree: pre.revision.tree } : {}),
      ...(pre.revision.origin ? { origin: pre.revision.origin } : {}),
      archive_sha256: pre.revision.archiveSha256,
    },
    ...(campaign.context.deployment ? { deployment: campaign.context.deployment } : {}),
    campaign: { id: state.campaignId, unit: unit.key },
  };
  return {
    workflowId: pre.resolved.workflowIds[unit.workflow],
    postScriptId: pre.resolved.postScriptId,
    agentSkillIds: [...NEUTRAL_PRESET.agentSkillIds],
    launchPolicy: campaign.scans.launchPolicy,
    repo_kind: 'local',
    repo_full: campaign.snapshot.folder,
    repo_scope: unit.scope,
    dependencies: [],
    configuration,
    ...(campaign.scans.jobLimit ? { jobLimit: campaign.scans.jobLimit } : {}),
    model: campaign.model.model,
    model_provider: campaign.model.provider,
    harness: campaign.model.harness,
    ...(campaign.model.thinkingEffort ? { thinking_effort: campaign.model.thinkingEffort } : {}),
    ...(campaign.model.postProcessingThinkingEffort
      ? { post_processing_thinking_effort: campaign.model.postProcessingThinkingEffort }
      : {}),
    ...(campaign.model.accessProgram ? { codex_access_program: campaign.model.accessProgram } : {}),
    severity_ranker: pre.scanRankerContent,
    severity_ranker_mode: NEUTRAL_PRESET.severityRankerMode,
    extra: campaign.scans.extra,
  };
}

/** Configuration the API must echo back; a mismatch means the API ignored part of the preset. */
function scanEchoProblems(ctx, scan) {
  const problems = [];
  const configuration = scan?.configuration || {};
  if (scan?.sourceRevision && scan.sourceRevision.commit !== ctx.pre.revision.commit) problems.push('sourceRevision');
  if (!scan?.sourceRevision && configuration.source_revision?.commit !== ctx.pre.revision.commit)
    problems.push('source_revision');
  if (configuration.job_limit_action !== NEUTRAL_PRESET.jobLimitAction) problems.push('job_limit_action');
  if (configuration.repeat_runs !== NEUTRAL_PRESET.repeatRuns) problems.push('repeat_runs');
  if ((scan?.agentSkillIds || []).length) problems.push('agentSkillIds');
  if (scan?.severityRankerMode && scan.severityRankerMode !== NEUTRAL_PRESET.severityRankerMode)
    problems.push('severityRankerMode');
  if (ctx.campaign.model.accessProgram && scan?.codexAccessProgram !== ctx.campaign.model.accessProgram) {
    problems.push('codexAccessProgram');
  }
  if (scan?.repoFull && scan.repoFull !== ctx.campaign.snapshot.folder) problems.push('repoFull');
  return problems;
}

function newUnitRecord(unit, workflowId) {
  return {
    key: unit.key,
    workflow: unit.workflow,
    workflowId,
    scope: unit.scope,
    scanId: null,
    creating: null,
    status: null,
    outcome: null,
    completeness: null,
    final: false,
    createdAt: null,
    firstRunningAt: null,
    finishedAt: null,
    observedTerminalAt: null,
    jobsStarted: 0,
    jobLimit: null,
    attempts: null,
    incompleteUnits: [],
    analysisComplete: null,
    refusedUnits: 0,
    findings: null,
    throttle: { episodes: 0, totalWaitMs: 0, currentSince: null, kinds: [], lastRetryAfter: null },
    held: { since: null },
    resumes: 0,
    resumeLog: [],
    stoppedByCampaign: false,
    error: null,
    failure: null,
    lastChangeAt: null,
    signature: null,
  };
}

function ensureUnits(ctx) {
  for (const unit of plannedUnits(ctx.campaign)) {
    if (!ctx.state.units[unit.key])
      ctx.state.units[unit.key] = newUnitRecord(unit, ctx.pre.resolved.workflowIds[unit.workflow]);
  }
}

function unitLabel(unit) {
  return `${unit.workflow} [${plainScope(unit.scope)}]`;
}

/** Find a scan this campaign created for `unit` when the create response was lost. */
async function recoverScan(ctx, unit) {
  const scans = await getAllPages(ctx.api, '/api/scans', { status: 'all' }, { pageSize: 100 });
  const match = scans.find(
    (scan) =>
      scan?.configuration?.campaign?.id === ctx.state.campaignId && scan.configuration.campaign.unit === unit.key
  );
  return match || null;
}

async function adoptScan(ctx, unit, scan, how) {
  unit.scanId = String(scan.id);
  unit.creating = null;
  unit.createdAt = scan.insertedAt || iso(ctx.now());
  unit.status = scan.status;
  unit.lastChangeAt = iso(ctx.now());
  save(ctx, `scan-${how}`);
  ctx.log.info('scan_created', `Scan ${unit.scanId} ${how} for ${unitLabel(unit)} (${scan.status})`, {
    scanId: unit.scanId,
    unit: unit.key,
    workflowId: unit.workflowId,
    how,
  });
  const echo = scanEchoProblems(ctx, scan);
  if (echo.length) {
    unit.final = true;
    unit.outcome = 'rejected_configuration';
    unit.error = `The API did not keep: ${echo.join(', ')}`;
    save(ctx, 'scan-rejected');
    try {
      await ctx.api.patch(`/api/scans/${unit.scanId}`, { status: 'stopped' });
    } catch {
      // Reported below either way.
    }
    throw new CampaignError(
      `Scan ${unit.scanId} was stopped: the API did not keep the campaign's ${echo.join(', ')}. This API version does not support the neutral preset as configured.`
    );
  }
}

async function recoverPendingCreates(ctx) {
  for (const unit of Object.values(ctx.state.units)) {
    if (!unit.creating || unit.scanId) continue;
    const scan = await recoverScan(ctx, unit);
    if (scan) await adoptScan(ctx, unit, scan, 'recovered');
    else {
      unit.creating = null;
      save(ctx, 'scan-create-cleared');
    }
  }
}

async function launchScans(ctx) {
  const units = Object.values(ctx.state.units);
  const active = units.filter((unit) => unit.scanId && !unit.final).length;
  let capacity = ctx.campaign.scans.maxConcurrent - active;
  for (const unit of units) {
    if (capacity <= 0) break;
    if (unit.scanId || unit.final) continue;
    if (ctx.state.policyHalt) break;
    unit.creating = { at: iso(ctx.now()) };
    save(ctx, 'scan-creating');
    let scan;
    try {
      scan = await ctx.api.post('/api/scans', scanRequestBody(ctx, unit));
    } catch (error) {
      if (error instanceof ApiError && error.network) {
        const recovered = await recoverScan(ctx, unit).catch(() => null);
        if (recovered) {
          await adoptScan(ctx, unit, recovered, 'recovered');
          capacity -= 1;
          continue;
        }
      }
      unit.creating = null;
      save(ctx, 'scan-create-failed');
      throw new CampaignError(`Creating the scan for ${unitLabel(unit)} failed: ${error.message}`);
    }
    ctx.hooks.afterCreate?.('scan', unit.key);
    await adoptScan(ctx, unit, scan, 'created');
    capacity -= 1;
  }
}

function allLaunched(ctx) {
  return Object.values(ctx.state.units).every((unit) => unit.scanId || unit.final);
}

function allFinal(ctx) {
  return Object.values(ctx.state.units).every((unit) => unit.final);
}

function attemptsFrom(summary) {
  if (!summary || typeof summary !== 'object') return null;
  const pick = (key) => (Number.isFinite(Number(summary[key])) ? Number(summary[key]) : 0);
  return {
    total: pick('totalAttempts'),
    completed: pick('completedAttempts'),
    running: pick('runningAttempts'),
    failed: pick('failedAttempts'),
    step: pick('stepAttempts'),
    stepCompleted: pick('stepCompletedAttempts'),
    stepFailed: pick('stepFailedAttempts'),
    post: pick('postAttempts'),
    postCompleted: pick('postCompletedAttempts'),
    postFailed: pick('postFailedAttempts'),
    activeJobs: pick('activeJobCount'),
  };
}

function incompleteUnitsFrom(scan) {
  return (Array.isArray(scan?.incomplete_units) ? scan.incomplete_units : []).map((unit) => ({
    unit_id: String(unit?.unit_id ?? ''),
    scope: String(unit?.scope ?? '').slice(0, 500),
    workflow: unit?.workflow == null ? null : String(unit.workflow),
    status: String(unit?.status ?? 'failed'),
    reason: String(unit?.reason ?? '').slice(0, 1000),
    attempts: Number.isInteger(unit?.attempts) ? unit.attempts : 0,
  }));
}

/** Update a unit from one scan read. Returns 'changed' | 'same'; may set halt/pause on ctx. */
async function observeScan(ctx, unit, scan) {
  const nowMs = ctx.now();
  const view = classifyScan(scan);
  const attempts = attemptsFrom(scan.statusSummary);
  const signature = JSON.stringify([scan.status, scan.jobsStarted, attempts, scan.updatedAt]);
  const changed = signature !== unit.signature;
  unit.signature = signature;
  if (changed) unit.lastChangeAt = iso(nowMs);
  const previousStatus = unit.status;
  unit.status = scan.status;
  unit.jobsStarted = Number(scan.jobsStarted) || 0;
  unit.jobLimit = scan.jobLimit ?? null;
  unit.attempts = attempts;
  unit.createdAt ||= scan.insertedAt || null;
  if (!unit.firstRunningAt && ['running', 'prewarming_cache', 'post_processing'].includes(scan.status)) {
    unit.firstRunningAt = iso(nowMs);
  }
  unit.findings = {
    raw: scan.rawCandidates ?? scan.findings ?? null,
    canonical: scan.canonicalFindings ?? null,
  };

  // Provider rate and usage limits: the engine retries on its own; the runner waits.
  if (view.kind === 'rate_limited') {
    if (!unit.throttle.currentSince) {
      unit.throttle.currentSince = iso(nowMs);
      unit.throttle.episodes += 1;
      ctx.log.warn(
        'scan_rate_limited',
        `Scan ${unit.scanId} ${unitLabel(unit)} is waiting on a provider limit (${view.limitKind}); the engine retries after ${view.retryAfter || 'a delay'}`,
        {
          scanId: unit.scanId,
          limitKind: view.limitKind,
          retryAfter: view.retryAfter,
        }
      );
    }
    if (!unit.throttle.kinds.includes(view.limitKind)) unit.throttle.kinds.push(view.limitKind);
    unit.throttle.lastRetryAfter = view.retryAfter;
    const waited = nowMs - Date.parse(unit.throttle.waitWindowStart || unit.throttle.currentSince);
    if (waited > ctx.campaign.limits.maxRateLimitWaitMs) {
      ctx.pauseRequest ||= {
        reason: 'rate_limit_wait',
        message: `Scan ${unit.scanId} (${unitLabel(unit)}) has waited ${Math.round(waited / 60000)} min on a provider ${view.limitKind} limit, longer than limits.maxRateLimitWaitSeconds. The scan was left as it is and the engine keeps retrying; re-run the same command later to continue.`,
        scanIds: [unit.scanId],
      };
    }
    return changed;
  }
  if (unit.throttle.currentSince) {
    unit.throttle.totalWaitMs += nowMs - Date.parse(unit.throttle.currentSince);
    unit.throttle.currentSince = null;
    unit.throttle.waitWindowStart = null;
    ctx.log.info(
      'scan_rate_limit_cleared',
      `Scan ${unit.scanId} ${unitLabel(unit)} is no longer rate limited (${scan.status})`,
      {
        scanId: unit.scanId,
      }
    );
  }

  if (view.kind === 'active') {
    unit.held.since = null;
    if (changed && previousStatus !== scan.status) {
      ctx.log.info(
        'scan_status',
        `Scan ${unit.scanId} ${unitLabel(unit)}: ${scan.status}, ${unit.jobsStarted} jobs started`,
        {
          scanId: unit.scanId,
          status: scan.status,
          jobsStarted: unit.jobsStarted,
        }
      );
    }
    return changed;
  }

  if (view.kind === 'paused' || (view.kind === 'stopped' && unit.stoppedByCampaign)) {
    if (unit.stoppedByCampaign) return changed;
    // Paused by someone else (an operator, or the engine on low storage): wait and report.
    if (!unit.held.since) {
      unit.held.since = iso(nowMs);
      ctx.log.warn(
        'scan_paused',
        `Scan ${unit.scanId} ${unitLabel(unit)} is paused outside the campaign; waiting for it to be resumed`,
        {
          scanId: unit.scanId,
        }
      );
    }
    return changed;
  }

  if (view.kind === 'completed') {
    unit.final = true;
    unit.completeness = view.completeness;
    unit.outcome = view.completeness === 'complete' ? 'completed' : 'completed_incomplete';
    unit.incompleteUnits = incompleteUnitsFrom(scan);
    unit.analysisComplete = typeof scan.analysis_complete === 'boolean' ? scan.analysis_complete : null;
    unit.refusedUnits = refusedUnits(scan).length;
    unit.finishedAt = scan.updatedAt || iso(nowMs);
    unit.observedTerminalAt = iso(nowMs);
    const detail =
      view.completeness === 'complete'
        ? 'analysis complete'
        : view.completeness === 'unknown'
          ? 'analysis completeness not reported by the API'
          : `${unit.incompleteUnits.length} unit(s) not analysed (${unit.refusedUnits} refused by the provider)`;
    ctx.log[view.completeness === 'complete' ? 'info' : 'warn'](
      'scan_completed',
      `Scan ${unit.scanId} ${unitLabel(unit)} completed: ${detail}`,
      {
        scanId: unit.scanId,
        completeness: view.completeness,
        incompleteUnits: unit.incompleteUnits.length,
        refusedUnits: unit.refusedUnits,
      }
    );
    return true;
  }

  if (view.kind === 'failed' || view.kind === 'stopped') {
    unit.failure = view.failure;
    unit.error = view.error;
    if (view.failure === 'policy') {
      unit.final = true;
      unit.outcome = 'policy_blocked';
      unit.finishedAt = scan.updatedAt || iso(nowMs);
      unit.observedTerminalAt = iso(nowMs);
      ctx.log.error(
        'scan_policy_blocked',
        `Scan ${unit.scanId} ${unitLabel(unit)} was blocked by the provider's safety policy. It is recorded and never retried or resubmitted.`,
        { scanId: unit.scanId, error: view.error }
      );
      if (ctx.campaign.limits.onPolicyBlock === 'stop') ctx.state.policyHalt = { scanId: unit.scanId, at: iso(nowMs) };
      return true;
    }
    if (view.kind === 'stopped') {
      unit.final = true;
      unit.outcome = 'stopped_externally';
      unit.finishedAt = scan.updatedAt || iso(nowMs);
      unit.observedTerminalAt = iso(nowMs);
      ctx.log.warn(
        'scan_stopped',
        `Scan ${unit.scanId} ${unitLabel(unit)} was stopped outside the campaign; it is left out of the assessment`,
        {
          scanId: unit.scanId,
        }
      );
      return true;
    }
    const resumable = view.canResume && unit.resumes < ctx.campaign.limits.maxResumesPerScan;
    const resumeAllowed =
      (view.failure === 'transient' && ctx.campaign.limits.resumeTransientFailures) ||
      (view.failure === 'limit' && ctx.limitResumeScanIds?.has(unit.scanId));
    if (resumable && resumeAllowed) {
      await ctx.api.patch(`/api/scans/${unit.scanId}`, { status: 'pending' });
      unit.resumes += 1;
      unit.resumeLog.push({ at: iso(nowMs), failure: view.failure, error: view.error });
      ctx.limitResumeScanIds?.delete(unit.scanId);
      save(ctx, 'scan-resumed');
      ctx.log.warn(
        'scan_resumed',
        `Scan ${unit.scanId} ${unitLabel(unit)} failed (${view.failure}: ${view.error || 'no message'}); resumed (${unit.resumes}/${ctx.campaign.limits.maxResumesPerScan})`,
        {
          scanId: unit.scanId,
          failure: view.failure,
        }
      );
      return true;
    }
    if (view.failure === 'limit') {
      ctx.pauseRequest ||= {
        reason: 'account_limit',
        message: `Scan ${unit.scanId} (${unitLabel(unit)}) failed on an account, credit or sign-in limit: ${view.error || 'no message'}. Fix the account, then re-run the same command; the runner resumes this scan once.`,
        scanIds: [unit.scanId],
      };
      return changed;
    }
    unit.final = true;
    unit.outcome = 'failed';
    unit.finishedAt = scan.updatedAt || iso(nowMs);
    unit.observedTerminalAt = iso(nowMs);
    ctx.log.error(
      'scan_failed',
      `Scan ${unit.scanId} ${unitLabel(unit)} failed (${view.failure}): ${view.error || 'no message'}`,
      {
        scanId: unit.scanId,
        failure: view.failure,
      }
    );
    return true;
  }
  return changed;
}

function checkStall(ctx) {
  if (!ctx.campaign.limits.maxStallMs) return;
  const nowMs = ctx.now();
  for (const unit of Object.values(ctx.state.units)) {
    if (!unit.scanId || unit.final || unit.status === 'rate_limited') continue;
    const since = Math.max(Date.parse(unit.lastChangeAt || 0) || 0, ctx.runStartedAt);
    if (nowMs - since > ctx.campaign.limits.maxStallMs) {
      ctx.pauseRequest ||= {
        reason: 'stalled',
        message: `Scan ${unit.scanId} (${unitLabel(unit)}) has made no visible progress for longer than limits.maxStallSeconds. Check it in the UI, then re-run the same command.`,
        scanIds: [unit.scanId],
      };
    }
  }
}

function checkStopRequest(ctx) {
  const request = readJsonFile(ctx.paths.stopRequest);
  if (!request) return false;
  // A request left before this run started was merged (and removed) at start-up, so any
  // request seen here was made while this run was active.
  mergeStopRequest(ctx, request);
  return true;
}

function mergeStopRequest(ctx, request) {
  for (const id of request.scanIds || []) {
    const unit = Object.values(ctx.state.units).find((item) => item.scanId === String(id));
    if (unit) unit.stoppedByCampaign = true;
  }
  if (request.assessmentId && ctx.state.assessment?.id === String(request.assessmentId)) {
    ctx.state.assessment.stoppedByCampaign = true;
  }
  rmSync(ctx.paths.stopRequest, { force: true });
  save(ctx, 'stop-request-merged');
}

async function resumeCampaignStops(ctx) {
  for (const unit of Object.values(ctx.state.units)) {
    if (!unit.stoppedByCampaign || !unit.scanId || unit.final) continue;
    const scan = await ctx.api.get(`/api/scans/${unit.scanId}`);
    if (['paused', 'stopped'].includes(scan.status)) {
      await ctx.api.patch(`/api/scans/${unit.scanId}`, { status: 'pending' });
      ctx.log.info('scan_resumed', `Scan ${unit.scanId} ${unitLabel(unit)} resumed after a campaign stop`, {
        scanId: unit.scanId,
      });
    }
    unit.stoppedByCampaign = false;
    save(ctx, 'scan-unstopped');
  }
}

async function monitorScans(ctx) {
  let delay = ctx.campaign.polling.initialMs;
  // Each run starts a new waiting window, so a wait that paused the last run is measured afresh.
  for (const unit of Object.values(ctx.state.units)) {
    if (unit.throttle.currentSince) unit.throttle.waitWindowStart = iso(ctx.now());
  }
  for (;;) {
    if (checkStopRequest(ctx))
      throw new CampaignHalt(EXIT.stoppedByOperator, 'Stopped by --stop; re-run the same command to resume.');
    await launchScans(ctx);
    let changed = false;
    for (const unit of Object.values(ctx.state.units)) {
      if (!unit.scanId || unit.final) continue;
      let scan;
      try {
        scan = await ctx.api.get(`/api/scans/${unit.scanId}`);
      } catch (error) {
        if (error instanceof ApiError && error.status === 404) {
          unit.final = true;
          unit.outcome = 'missing';
          unit.error = 'The scan no longer exists (deleted outside the campaign).';
          ctx.log.error('scan_missing', `Scan ${unit.scanId} ${unitLabel(unit)} no longer exists`, {
            scanId: unit.scanId,
          });
          changed = true;
          continue;
        }
        throw error;
      }
      if (await observeScan(ctx, unit, scan)) changed = true;
    }
    checkStall(ctx);
    save(ctx, 'monitor-tick');
    if (ctx.state.policyHalt && !ctx.state.policyHalt.reported) {
      ctx.state.policyHalt.reported = true;
      save(ctx, 'policy-halt');
      throw new CampaignHalt(
        EXIT.stoppedOnPolicyBlock,
        `Scan ${ctx.state.policyHalt.scanId} was blocked by the provider's safety policy and limits.onPolicyBlock is "stop". Other running scans were left as they are. Re-run the same command to continue without the blocked scan.`
      );
    }
    if (ctx.pauseRequest) {
      ctx.state.pause = { ...ctx.pauseRequest, at: iso(ctx.now()) };
      save(ctx, 'paused');
      throw new CampaignHalt(EXIT.pausedOnLimit, ctx.pauseRequest.message);
    }
    if (allFinal(ctx)) return;
    if (ctx.hooks.onTick) await ctx.hooks.onTick('scans', ctx.state);
    delay = changed
      ? ctx.campaign.polling.initialMs
      : Math.min(ctx.campaign.polling.maxMs, delay * ctx.campaign.polling.factor);
    await ctx.sleep(delay);
  }
}

// --------------------------------------------------------------------------------------
// Phase 3 and 4: assessment

function memberUnits(ctx) {
  return Object.values(ctx.state.units).filter(
    (unit) => unit.final && unit.status === 'completed' && ['completed', 'completed_incomplete'].includes(unit.outcome)
  );
}

export function assessmentRequestBody(ctx) {
  const { campaign, pre } = ctx;
  const selection = pre.resolved.assessmentModel;
  const scanIds = memberUnits(ctx).map((unit) => unit.scanId);
  return {
    name: assessmentDisplayName(ctx),
    scanIds,
    asvsLevel: campaign.assessment.asvsLevel,
    model: selection.model,
    modelProvider: selection.provider,
    harness: selection.harness,
    ...(selection.thinkingEffort ? { thinkingEffort: selection.thinkingEffort } : {}),
    ...(selection.accessProgram ? { codexAccessProgram: selection.accessProgram } : {}),
    ...(pre.resolved.assessmentSeverityRankerId ? { severityRankerId: pre.resolved.assessmentSeverityRankerId } : {}),
    ...(campaign.assessment.jobLimit ? { jobLimit: campaign.assessment.jobLimit } : {}),
    ...(campaign.assessment.stages ? { stages: campaign.assessment.stages } : {}),
    deploymentContext: deploymentText(campaign),
    ...(campaign.context.attackerModel ? { attackerModel: campaign.context.attackerModel } : {}),
    autoStart: false,
  };
}

function assessmentEchoProblems(body, assessment) {
  const problems = [];
  const configuration = assessment?.configuration || {};
  const sent = [...body.scanIds].sort();
  const stored = (assessment?.scanIds || []).map(String).sort();
  if (JSON.stringify(sent) !== JSON.stringify(stored)) problems.push('scanIds');
  if ((configuration.deploymentContext ?? '') !== body.deploymentContext) problems.push('deploymentContext');
  if (body.attackerModel && configuration.attackerModel !== body.attackerModel) problems.push('attackerModel');
  if (body.codexAccessProgram && configuration.codexAccessProgram !== body.codexAccessProgram)
    problems.push('codexAccessProgram');
  if (
    body.severityRankerId &&
    configuration.severityRankerId != null &&
    String(configuration.severityRankerId) !== body.severityRankerId
  ) {
    problems.push('severityRankerId');
  }
  return problems;
}

async function recoverAssessment(ctx) {
  const name = assessmentDisplayName(ctx);
  const items = await getAllPages(ctx.api, '/api/assessments', {}, { pageSize: 200 });
  return items.find((item) => item?.name === name) || null;
}

async function ensureAssessment(ctx) {
  ctx.state.assessment ||= {
    id: null,
    creating: null,
    name: assessmentDisplayName(ctx),
    memberScanIds: [],
    started: false,
    startedAt: null,
    status: null,
    stage: null,
    stages: {},
    resumes: 0,
    resumeLog: [],
    stoppedByCampaign: false,
    lastChangeAt: null,
    signature: null,
    counts: null,
    error: null,
    policyBlocked: false,
    echoProblems: [],
  };
  const record = ctx.state.assessment;
  if (record.id) return record;
  if (record.creating) {
    const recovered = await recoverAssessment(ctx);
    if (recovered) {
      record.id = String(recovered.id);
      record.creating = null;
      record.memberScanIds = (recovered.scanIds || []).map(String);
      save(ctx, 'assessment-recovered');
      ctx.log.info('assessment_created', `Assessment ${record.id} recovered (created by an earlier run)`, {
        assessmentId: record.id,
      });
      return record;
    }
    record.creating = null;
  }
  const body = assessmentRequestBody(ctx);
  if (!body.scanIds.length)
    throw new CampaignError(
      'No scan finished, so there is nothing to assess. See the summary for why each scan ended.'
    );
  record.creating = { at: iso(ctx.now()) };
  save(ctx, 'assessment-creating');
  let created;
  try {
    created = await ctx.api.post('/api/assessments', body);
  } catch (error) {
    if (error instanceof ApiError && error.network) {
      created = await recoverAssessment(ctx).catch(() => null);
    }
    if (!created) {
      record.creating = null;
      save(ctx, 'assessment-create-failed');
      throw new CampaignError(`Creating the assessment failed: ${error.message}`);
    }
  }
  ctx.hooks.afterCreate?.('assessment', null);
  record.id = String(created.id);
  record.creating = null;
  record.memberScanIds = body.scanIds;
  record.status = created.status;
  record.stage = created.stage;
  record.echoProblems = assessmentEchoProblems(body, created);
  save(ctx, 'assessment-created');
  ctx.log.info('assessment_created', `Assessment ${record.id} created (stopped) over ${body.scanIds.length} scan(s)`, {
    assessmentId: record.id,
    scanIds: body.scanIds,
  });
  return record;
}

function assertAssessmentEcho(ctx, record) {
  if (record.echoProblems?.length) {
    throw new CampaignError(
      `Assessment ${record.id} was left stopped: the API did not keep ${record.echoProblems.join(', ')}. This API version does not support that campaign setting; remove it from the campaign file or upgrade the API, then delete the assessment and re-run.`
    );
  }
}

async function importTools(ctx) {
  const record = await ensureAssessment(ctx);
  assertAssessmentEcho(ctx, record);
  ctx.state.toolImport ||= {
    uploaded: [],
    failed: [],
    skippedExisting: [],
    notRun: [],
    manifestSha256: null,
    done: false,
  };
  const importState = ctx.state.toolImport;
  if (!ctx.pre.tools) {
    importState.done = true;
    importState.note = 'No tool output configured.';
    save(ctx, 'tools-none');
    return;
  }
  if (importState.done) return;
  importState.manifestSha256 = ctx.pre.tools.manifestSha256;
  importState.notRun = ctx.pre.tools.notRun;
  const existing = await ctx.api.get(`/api/assessments/${record.id}/tool-runs`);
  const existingShas = new Set(
    (Array.isArray(existing) ? existing : existing?.items || []).map((run) => run?.rawSha256)
  );
  const manifest = JSON.parse(readFileSync(ctx.pre.tools.manifestFile, 'utf8'));
  const entries = manifestEntries(manifest, ctx.pre.tools.dir);
  const pending = [];
  for (const entry of entries) {
    if (entry.sha256 && existingShas.has(entry.sha256)) {
      if (!importState.skippedExisting.includes(entry.name)) importState.skippedExisting.push(entry.name);
      ctx.log.info(
        'tool_import_skipped',
        `Tool output ${entry.name} is already imported (sha256 ${entry.sha256.slice(0, 12)})`
      );
    } else pending.push(entry);
  }
  const result = await uploadEntries(pending, {
    api: ctx.api.baseUrl,
    assessmentId: record.id,
    fetchImpl: ctx.api.scopedFetch,
    log: (line) => ctx.log.info('tool_import', `Tool import: ${line}`),
  });
  importState.uploaded.push(...result.uploaded);
  importState.failed = result.failed;
  importState.done = true;
  save(ctx, 'tools-imported');
  if (result.failed.length && ctx.campaign.tools.required) {
    importState.done = false;
    save(ctx, 'tools-failed');
    throw new CampaignError(`Importing tool output failed for ${result.failed.join(', ')} and tools.required is true.`);
  }
  if (result.failed.length) ctx.log.warn('tool_import_failed', `Tool output not imported: ${result.failed.join(', ')}`);
}

async function monitorAssessment(ctx) {
  const record = ctx.state.assessment;
  assertAssessmentEcho(ctx, record);
  let delay = ctx.campaign.polling.initialMs;
  let waitWindowStart = ctx.now();
  for (;;) {
    if (checkStopRequest(ctx))
      throw new CampaignHalt(EXIT.stoppedByOperator, 'Stopped by --stop; re-run the same command to resume.');
    const assessment = await ctx.api.get(`/api/assessments/${record.id}`);
    const nowMs = ctx.now();
    const signature = JSON.stringify([assessment.status, assessment.stage, assessment.counts?.jobs]);
    const changed = signature !== record.signature;
    record.signature = signature;
    if (changed) {
      record.lastChangeAt = iso(nowMs);
      waitWindowStart = nowMs;
    }
    if (assessment.stage && assessment.stage !== record.stage) {
      ctx.log.info('assessment_stage', `Assessment ${record.id}: stage ${assessment.stage} (${assessment.status})`, {
        assessmentId: record.id,
        stage: assessment.stage,
      });
    }
    record.status = assessment.status;
    record.stage = assessment.stage;
    record.counts = assessment.counts ?? null;
    if (assessment.stage) {
      record.stages[assessment.stage] ||= { firstSeenAt: iso(nowMs), lastSeenAt: null };
      record.stages[assessment.stage].lastSeenAt = iso(nowMs);
    }
    record.startedAtApi = assessment.startedAt ?? record.startedAtApi ?? null;
    record.completedAtApi = assessment.completedAt ?? null;

    if (assessment.status === 'stopped') {
      if (!record.started || record.stoppedByCampaign) {
        await ctx.api.patch(`/api/assessments/${record.id}`, { status: 'pending' });
        const first = !record.started;
        record.started = true;
        record.startedAt ||= iso(nowMs);
        record.stoppedByCampaign = false;
        save(ctx, 'assessment-started');
        ctx.log.info('assessment_started', `Assessment ${record.id} ${first ? 'started' : 'resumed'}`, {
          assessmentId: record.id,
        });
        await ctx.sleep(ctx.campaign.polling.initialMs);
        continue;
      }
      save(ctx, 'assessment-stopped');
      throw new CampaignHalt(
        EXIT.stoppedByOperator,
        `Assessment ${record.id} was stopped outside the campaign. Set it to pending (or re-run after resuming it) to continue.`
      );
    }
    if (assessment.status === 'completed') {
      record.finishedAt = assessment.completedAt || iso(nowMs);
      save(ctx, 'assessment-completed');
      ctx.log.info('assessment_completed', `Assessment ${record.id} completed`, { assessmentId: record.id });
      return;
    }
    if (assessment.status === 'failed') {
      const { failure, error } = classifyAssessmentFailure(assessment);
      record.error = error;
      if (failure === 'policy') {
        record.policyBlocked = true;
        save(ctx, 'assessment-policy');
        throw new CampaignHalt(
          EXIT.stoppedOnPolicyBlock,
          `Assessment ${record.id} failed on a provider safety-policy block: ${error}. It is not retried; blocked jobs stay failed.`
        );
      }
      const allowed =
        failure === 'transient' &&
        ctx.campaign.limits.resumeTransientFailures &&
        record.resumes < ctx.campaign.limits.maxAssessmentResumes;
      if (allowed) {
        await ctx.api.patch(`/api/assessments/${record.id}`, { status: 'pending' });
        record.resumes += 1;
        record.resumeLog.push({ at: iso(nowMs), failure, error });
        save(ctx, 'assessment-resumed');
        ctx.log.warn(
          'assessment_resumed',
          `Assessment ${record.id} failed (${failure}: ${error}); resumed (${record.resumes})`
        );
        continue;
      }
      save(ctx, 'assessment-failed');
      if (failure === 'limit') {
        ctx.state.pause = {
          reason: 'account_limit',
          message: `Assessment ${record.id} failed on an account limit: ${error}`,
          at: iso(nowMs),
        };
        save(ctx, 'paused');
        throw new CampaignHalt(
          EXIT.pausedOnLimit,
          `Assessment ${record.id} failed on an account, credit or sign-in limit (${error}). Fix it, set the assessment to pending, then re-run.`
        );
      }
      throw new CampaignError(`Assessment ${record.id} failed (${failure}): ${error || 'no message'}.`);
    }
    // pending or running: wait, but not forever on a provider limit.
    if (nowMs - waitWindowStart > ctx.campaign.limits.maxRateLimitWaitMs) {
      const pendingJobs = await getAllPages(
        ctx.api,
        `/api/assessments/${record.id}/jobs`,
        { status: 'pending' },
        { pageSize: 200, maxPages: 5 }
      );
      const deferred = pendingJobs.filter(
        (job) => Number(job?.rateLimitDeferrals) > 0 && Date.parse(job?.availableAt) > nowMs
      );
      if (deferred.length) {
        ctx.state.pause = {
          reason: 'rate_limit_wait',
          message: `Assessment ${record.id} has ${deferred.length} job(s) deferred by a provider limit`,
          at: iso(nowMs),
        };
        save(ctx, 'paused');
        throw new CampaignHalt(
          EXIT.pausedOnLimit,
          `Assessment ${record.id} has made no progress for longer than limits.maxRateLimitWaitSeconds and ${deferred.length} job(s) are deferred by a provider limit. The engine keeps retrying; re-run the same command later.`
        );
      }
    }
    if (ctx.campaign.limits.maxStallMs && nowMs - waitWindowStart > ctx.campaign.limits.maxStallMs) {
      ctx.state.pause = {
        reason: 'stalled',
        message: `Assessment ${record.id} made no visible progress`,
        at: iso(nowMs),
      };
      save(ctx, 'paused');
      throw new CampaignHalt(
        EXIT.pausedOnLimit,
        `Assessment ${record.id} has made no visible progress for longer than limits.maxStallSeconds.`
      );
    }
    save(ctx, 'assessment-tick');
    if (ctx.hooks.onTick) await ctx.hooks.onTick('assessment', ctx.state);
    delay = changed
      ? ctx.campaign.polling.initialMs
      : Math.min(ctx.campaign.polling.maxMs, delay * ctx.campaign.polling.factor);
    await ctx.sleep(delay);
  }
}

// --------------------------------------------------------------------------------------
// Phase 5: export

function scanProjection(scan) {
  return {
    id: String(scan.id),
    workflowId: scan.workflowId ?? null,
    workflowName: scan.workflowName ?? null,
    repoFull: scan.repoFull ?? null,
    repoKind: scan.repoKind ?? null,
    repoScope: scan.repoScope ?? null,
    commitSha: scan.commitSha ?? null,
    sourceRevision: scan.sourceRevision ?? null,
    status: scan.status,
    model: scan.model ?? null,
    modelProvider: scan.modelProvider ?? null,
    harness: scan.harness ?? null,
    thinkingEffort: scan.thinkingEffort ?? null,
    codexAccessProgram: scan.codexAccessProgram ?? null,
    severityRankerMode: scan.severityRankerMode ?? null,
    postScriptId: scan.postScriptId ?? null,
    agentSkillIds: scan.agentSkillIds ?? [],
    jobLimit: scan.jobLimit ?? null,
    jobsStarted: scan.jobsStarted ?? null,
    findings: scan.findings ?? null,
    rawCandidates: scan.rawCandidates ?? null,
    canonicalFindings: scan.canonicalFindings ?? null,
    analysis_complete: scan.analysis_complete ?? null,
    incomplete_units: scan.incomplete_units ?? null,
    insertedAt: scan.insertedAt ?? null,
    updatedAt: scan.updatedAt ?? null,
    lastResumedAt: scan.lastResumedAt ?? null,
  };
}

async function auditUsage(ctx, pathname) {
  try {
    const events = await getAllAuditEvents(ctx.api, pathname, { event: 'attempt_finished' });
    return sumAuditUsage(events);
  } catch (error) {
    if (error instanceof ApiError && [404, 422].includes(error.status)) return null;
    throw error;
  }
}

async function exportOutputs(ctx) {
  const record = ctx.state.assessment;
  const dir = ctx.paths.exports;
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const files = [];
  const write = (name, content) => {
    const text = ctx.redactor.text(typeof content === 'string' ? content : `${JSON.stringify(content, null, 2)}\n`, {
      emails: false,
    });
    const file = path.join(dir, name);
    writeTextAtomic(file, text);
    files.push({ file: name, sha256: sha256Hex(text), bytes: Buffer.byteLength(text) });
  };
  const id = record.id;
  const report = await ctx.api.get(`/api/assessments/${id}/report`, { format: 'json' });
  write('assessment-report.json', report);
  write('assessment-report.md', await ctx.api.getText(`/api/assessments/${id}/report`, { format: 'markdown' }));
  write('assessment.json', await ctx.api.get(`/api/assessments/${id}`));
  write('findings.json', await getAllPages(ctx.api, `/api/assessments/${id}/findings`, { includeDuplicates: 'true' }));
  write('requirements.json', await getAllPages(ctx.api, `/api/assessments/${id}/requirements`));
  const jobs = await getAllPages(ctx.api, `/api/assessments/${id}/jobs`);
  write('assessment-jobs.json', jobs);
  write('tool-runs.json', await ctx.api.get(`/api/assessments/${id}/tool-runs`));
  const scans = [];
  const usage = { scans: {}, assessment: null };
  for (const unit of Object.values(ctx.state.units)) {
    if (!unit.scanId) continue;
    try {
      scans.push({ unit: unit.key, ...scanProjection(await ctx.api.get(`/api/scans/${unit.scanId}`)) });
    } catch (error) {
      scans.push({ unit: unit.key, id: unit.scanId, error: error.message });
    }
    usage.scans[unit.scanId] = await auditUsage(ctx, `/api/scans/${unit.scanId}/audit-events`);
  }
  usage.assessment = await auditUsage(ctx, `/api/assessments/${id}/audit-events`);
  write('scans.json', scans);
  write('usage.json', usage);
  const rateLimitDeferrals = jobs.reduce((total, job) => total + (Number(job?.rateLimitDeferrals) || 0), 0);
  const failedJobs = jobs
    .filter((job) => job?.status === 'failed')
    .map((job) => ({
      id: job.id,
      stage: job.stage,
      kind: job.kind,
      attempts: job.attempts,
      error: typeof job.error === 'string' ? job.error.split(/\s+/).join(' ').slice(0, 300) : null,
    }));
  ctx.state.exports = {
    dir,
    files,
    exportedAt: iso(ctx.now()),
    usage,
    rateLimitDeferrals,
    failedJobs,
    report: reportFacts(report),
  };
  save(ctx, 'exported');
  writeSummary(ctx);
}

function reportFacts(report) {
  const completeness = report?.analysis_completeness ?? report?.analysisCompleteness ?? null;
  return {
    reportVersion: report?.report_version ?? null,
    analysisCompleteness: completeness
      ? { status: completeness.status ?? null, statement: completeness.statement ?? null }
      : null,
    assurance: report?.assurance ?? report?.assurance_statement ?? null,
    limitations: Array.isArray(report?.limitations) ? report.limitations : null,
  };
}

export function computeExitCode(state) {
  const units = Object.values(state.units || {});
  if (units.some((unit) => unit.outcome === 'policy_blocked') || state.assessment?.policyBlocked)
    return EXIT.stoppedOnPolicyBlock;
  const incomplete =
    units.some((unit) => unit.outcome !== 'completed') ||
    (state.toolImport?.failed || []).length > 0 ||
    (state.exports?.failedJobs || []).length > 0 ||
    (state.exports?.report?.analysisCompleteness?.status &&
      state.exports.report.analysisCompleteness.status !== 'complete');
  return incomplete ? EXIT.completeWithIncompleteUnits : EXIT.complete;
}

function writeSummary(ctx) {
  const summary = buildSummary(ctx.state, {
    campaign: ctx.campaign,
    campaignFile: ctx.campaignFile,
    campaignFileSha256: ctx.campaignFileSha256,
    exitCode: computeExitCode(ctx.state),
    generatedAt: iso(ctx.now()),
  });
  const json = ctx.redactor.text(`${JSON.stringify(summary, null, 2)}\n`, { emails: false });
  const markdown = ctx.redactor.text(renderSummaryMarkdown(summary), { emails: false });
  writeTextAtomic(path.join(ctx.campaign.outputDir, 'campaign-summary.json'), json);
  writeTextAtomic(path.join(ctx.campaign.outputDir, 'campaign-summary.md'), markdown);
  const sums = [
    ...(ctx.state.exports?.files || []).map((item) => `${item.sha256}  exports/${item.file}`),
    `${sha256Hex(json)}  campaign-summary.json`,
    `${sha256Hex(markdown)}  campaign-summary.md`,
  ];
  writeTextAtomic(path.join(ctx.campaign.outputDir, 'SHA256SUMS'), `${sums.join('\n')}\n`);
}

// --------------------------------------------------------------------------------------
// Entry points

function loadOrCreateState(ctx, pre) {
  const existing = readJsonFile(ctx.paths.state);
  const identity = campaignIdentity(ctx.campaign, pre.revision.manifestSha256);
  if (existing) {
    if (existing.identity !== identity) {
      throw new StateError(
        `${ctx.paths.state} belongs to a different campaign (snapshot, workflows, scopes, model or preset changed). Use a new outputDir for a new campaign.`
      );
    }
    return existing;
  }
  return newState({
    campaignId: randomUUID().replace(/-/g, '').slice(0, 12),
    identity,
    name: ctx.campaign.name,
    now: iso(ctx.now()),
  });
}

function planPreview(ctx) {
  const units = plannedUnits(ctx.campaign).map((unit) => {
    const record = ctx.state?.units?.[unit.key];
    const body = scanRequestBody(ctx, unit);
    return {
      unit: unit.key,
      workflow: unit.workflow,
      workflowId: ctx.pre.resolved.workflowIds[unit.workflow],
      scope: unit.scope,
      existingScanId: record?.scanId ?? null,
      body: {
        ...body,
        severity_ranker: `(${ctx.campaign.preset.severityRanker}, sha256 ${ctx.pre.resolved.severityRankerSha256})`,
      },
    };
  });
  return {
    campaign: ctx.campaign.name,
    apiBaseUrl: ctx.api.baseUrl,
    outputDir: ctx.campaign.outputDir,
    stateExists: Boolean(ctx.state),
    revision: ctx.pre.revision,
    resolved: ctx.pre.resolved,
    scans: units,
    maxConcurrentScans: ctx.campaign.scans.maxConcurrent,
    assessment: {
      asvsLevel: ctx.campaign.assessment.asvsLevel,
      model: ctx.pre.resolved.assessmentModel,
      severityRankerId: ctx.pre.resolved.assessmentSeverityRankerId,
      jobLimit: ctx.campaign.assessment.jobLimit,
      stages: ctx.campaign.assessment.stages,
      deploymentContextChars: deploymentText(ctx.campaign).length,
      attackerModelChars: ctx.campaign.context.attackerModel.length,
    },
    tools: ctx.pre.tools
      ? { manifest: ctx.pre.tools.manifestFile, uploads: ctx.pre.tools.entries, notRun: ctx.pre.tools.notRun }
      : null,
    estimate: ctx.pre.estimate ? { exitCode: ctx.pre.estimate.exitCode, output: ctx.pre.estimate.output } : null,
    warnings: ctx.pre.warnings,
  };
}

function prepareOutputDir(campaign) {
  mkdirSync(campaign.outputDir, { recursive: true, mode: 0o700 });
  if (!statSync(campaign.outputDir).isDirectory()) throw new CampaignError(`${campaign.outputDir} is not a directory.`);
  const snapshotParent = path.dirname(campaign.snapshot.manifest);
  if (isInside(campaign.outputDir, path.join(snapshotParent, campaign.snapshot.folder))) {
    throw new CampaignError('outputDir must not be inside the snapshot folder.');
  }
}

function phaseRange({ phase, until }) {
  if (phase !== null && phase !== undefined) return [phase, phase];
  return [0, until ?? 5];
}

async function runPhases(ctx, options) {
  const [from, to] = phaseRange(options);
  const prior = readJsonFile(ctx.paths.state);
  ctx.pre = await preflight({
    campaign: ctx.campaign,
    api: ctx.api,
    log: ctx.log,
    redactor: ctx.redactor,
    runEstimate: options.estimate,
    previous: prior?.resolved || null,
  });
  ctx.state = loadOrCreateState(ctx, ctx.pre);
  const state = ctx.state;
  state.runs.push({
    startedAt: iso(ctx.now()),
    mode: options.phase !== null && options.phase !== undefined ? `phase ${options.phase}` : `until ${to}`,
    exitCode: null,
  });
  state.revision = ctx.pre.revision;
  state.resolved = ctx.pre.resolved;
  if (ctx.pre.estimate) {
    state.estimate = { ...ctx.pre.estimate, at: iso(ctx.now()) };
    writeJsonAtomic(
      path.join(ctx.campaign.outputDir, 'estimate.json'),
      ctx.redactor.value(state.estimate, { emails: false })
    );
  }
  ensureUnits(ctx);
  // A pause from the previous run is cleared: re-running is the operator's go-ahead.
  ctx.limitResumeScanIds = new Set(state.pause?.reason === 'account_limit' ? state.pause.scanIds || [] : []);
  state.pause = null;
  // Likewise a policy halt: the blocked scan stays recorded and the others continue.
  state.policyHalt = null;
  const pendingStop = readJsonFile(ctx.paths.stopRequest);
  if (pendingStop) mergeStopRequest(ctx, pendingStop);
  beginPhase(ctx, 0);
  finishPhase(ctx, 0);
  ctx.log.info(
    'preflight_ok',
    `Preflight passed: ${Object.keys(state.units).length} scan(s) planned on ${state.revision.snapshot} at commit ${state.revision.commit}`,
    { campaignId: state.campaignId, commit: state.revision.commit, accountId: state.resolved.accountId }
  );

  for (let index = Math.max(from, 1); index <= to; index += 1) {
    const missing = (PHASE_PREREQUISITES[index] || []).filter((required) => !phaseDone(ctx, required));
    if (missing.length) {
      throw new CampaignError(
        `Phase ${index} (${PHASES[index]}) needs phase ${missing.join(', ')} to finish first.`,
        EXIT.usage
      );
    }
    if (phaseDone(ctx, index)) continue;
    beginPhase(ctx, index);
    save(ctx, `phase-${index}-started`);
    if (index === 1) {
      await recoverPendingCreates(ctx);
      await resumeCampaignStops(ctx);
      await launchScans(ctx);
      if (allLaunched(ctx)) finishPhase(ctx, 1);
      else {
        const waiting = Object.values(state.units).filter((unit) => !unit.scanId && !unit.final).length;
        ctx.log.info(
          'scans_queued',
          `${waiting} scan(s) wait for a free slot (scans.maxConcurrent ${ctx.campaign.scans.maxConcurrent}); phase 2 launches them`
        );
        save(ctx, 'phase-1-partial');
      }
    } else if (index === 2) {
      await recoverPendingCreates(ctx);
      await resumeCampaignStops(ctx);
      await monitorScans(ctx);
      if (allLaunched(ctx)) finishPhase(ctx, 1);
      finishPhase(ctx, 2);
    } else if (index === 3) {
      await importTools(ctx);
      finishPhase(ctx, 3);
    } else if (index === 4) {
      await monitorAssessment(ctx);
      finishPhase(ctx, 4);
    } else if (index === 5) {
      await exportOutputs(ctx);
      finishPhase(ctx, 5);
    }
  }
  const exitCode = to >= 5 && phaseDone(ctx, 5) ? computeExitCode(state) : EXIT.complete;
  if (phaseDone(ctx, 5)) writeSummary(ctx);
  return exitCode;
}

function finishRun(ctx, exitCode, message) {
  if (!ctx.state) return;
  const run = ctx.state.runs[ctx.state.runs.length - 1];
  if (run) {
    run.finishedAt = iso(ctx.now());
    run.exitCode = exitCode;
    if (message) run.message = message;
  }
  try {
    save(ctx, 'run-finished');
    if (phaseDone(ctx, 5) || exitCode !== EXIT.complete) writeSummary(ctx);
  } catch {
    // The state was saved at the last checkpoint; the summary is best effort here.
  }
}

const EXIT_LABELS = {
  [EXIT.complete]: 'complete',
  [EXIT.error]: 'error',
  [EXIT.usage]: 'usage error',
  [EXIT.completeWithIncompleteUnits]: 'complete with incomplete units',
  [EXIT.pausedOnLimit]: 'paused on a provider or account limit',
  [EXIT.stoppedOnPolicyBlock]: 'stopped on a provider policy block',
  [EXIT.stoppedByOperator]: 'stopped by the operator',
};

export function exitLabel(code) {
  return EXIT_LABELS[code] || `exit ${code}`;
}

/** Run, resume or dry-run a campaign. Returns the process exit code. */
export async function runCampaign(options) {
  const { campaign } = options;
  const ctx = createContext(options);
  if (options.dryRun) {
    ctx.pre = await preflight({
      campaign,
      api: ctx.api,
      log: ctx.log,
      redactor: ctx.redactor,
      runEstimate: options.estimate,
    });
    const existing = readJsonFile(ctx.paths.state);
    ctx.state = existing || { campaignId: '<new>', units: {} };
    const plan = ctx.redactor.value(planPreview(ctx), { emails: false });
    (options.stdout || ((line) => process.stdout.write(`${line}\n`)))(JSON.stringify(plan, null, 2));
    ctx.log.info(
      'dry_run',
      `Dry run: ${plan.scans.length} scan(s) and one assessment would be created; nothing was created`
    );
    return EXIT.complete;
  }
  prepareOutputDir(campaign);
  ctx.log.setEventsFile?.(ctx.paths.events);
  const release = acquireLock(ctx.paths.lock);
  try {
    const exitCode = await runPhases(ctx, options);
    finishRun(ctx, exitCode);
    ctx.log[exitCode === EXIT.complete ? 'info' : 'warn'](
      'campaign_finished',
      `Campaign run finished: ${exitLabel(exitCode)}`,
      { exitCode }
    );
    return exitCode;
  } catch (error) {
    if (error instanceof CampaignHalt) {
      finishRun(ctx, error.exitCode, error.message);
      ctx.log.warn('campaign_halted', `${exitLabel(error.exitCode)}: ${error.message}`, { exitCode: error.exitCode });
      return error.exitCode;
    }
    if (error?.name === 'TestCrash') throw error;
    const exitCode = error instanceof CampaignError ? error.exitCode : EXIT.error;
    finishRun(ctx, exitCode, error.message);
    if (error instanceof PreflightError || error instanceof StateError || error instanceof CampaignConfigError) {
      ctx.log.error('campaign_error', error.message, { exitCode });
    } else {
      ctx.log.error('campaign_error', `Campaign run failed: ${error.message}`, { exitCode });
    }
    return exitCode;
  } finally {
    release();
  }
}

/** Read-only progress report. Never writes state or changes anything through the API. */
export async function campaignStatus(options) {
  const ctx = createContext(options);
  const state = readJsonFile(ctx.paths.state);
  const out = options.stdout || ((line) => process.stdout.write(`${line}\n`));
  if (!state) {
    out(`No campaign state at ${ctx.paths.state}.`);
    return EXIT.usage;
  }
  const rows = [];
  for (const unit of Object.values(state.units || {})) {
    let live = null;
    if (unit.scanId && !unit.final) {
      try {
        live = await ctx.api.get(`/api/scans/${unit.scanId}`);
      } catch (error) {
        live = { status: `unreadable (${error.message})` };
      }
    }
    rows.push({
      unit: unit.key,
      scanId: unit.scanId,
      status: live?.status ?? unit.status ?? 'not created',
      outcome: unit.outcome,
      jobsStarted: live?.jobsStarted ?? unit.jobsStarted,
      incompleteUnits: unit.incompleteUnits?.length ?? 0,
      throttleWaitMinutes: Math.round((unit.throttle?.totalWaitMs || 0) / 60000),
    });
  }
  let assessment = null;
  if (state.assessment?.id) {
    try {
      const live = await ctx.api.get(`/api/assessments/${state.assessment.id}`);
      assessment = { id: state.assessment.id, status: live.status, stage: live.stage, jobs: live.counts?.jobs ?? null };
    } catch (error) {
      assessment = { id: state.assessment.id, status: `unreadable (${error.message})` };
    }
  }
  const view = ctx.redactor.value(
    {
      campaignId: state.campaignId,
      name: state.name,
      revision: state.revision ? { snapshot: state.revision.snapshot, commit: state.revision.commit } : null,
      phases: state.phases,
      pause: state.pause,
      scans: rows,
      assessment,
      lastRun: state.runs?.[state.runs.length - 1] ?? null,
    },
    { emails: false }
  );
  if (options.jsonStdout) out(JSON.stringify(view, null, 2));
  else {
    out(`Campaign ${view.campaignId} "${view.name}" on ${view.revision?.snapshot} (${view.revision?.commit})`);
    for (const [name, phase] of Object.entries(view.phases || {})) out(`  phase ${name}: ${phase.status}`);
    if (view.pause) out(`  paused: ${view.pause.message}`);
    for (const row of rows) {
      out(
        `  ${row.unit.padEnd(42)} scan ${String(row.scanId ?? '-').padEnd(6)} ${String(row.status).padEnd(16)} ${row.outcome ?? ''} jobs=${row.jobsStarted ?? 0} incomplete=${row.incompleteUnits} throttle=${row.throttleWaitMinutes}m`
      );
    }
    if (assessment) out(`  assessment ${assessment.id}: ${assessment.status} ${assessment.stage ?? ''}`);
  }
  return EXIT.complete;
}

/** Ask the API to stop the campaign's running work gracefully. The state stays resumable. */
export async function stopCampaign(options) {
  const ctx = createContext(options);
  const state = readJsonFile(ctx.paths.state);
  if (!state) {
    ctx.log.error('stop', `No campaign state at ${ctx.paths.state}; nothing to stop.`);
    return EXIT.usage;
  }
  const request = { at: iso(ctx.now()), scanIds: [], assessmentId: null };
  for (const unit of Object.values(state.units || {})) {
    if (!unit.scanId || unit.final) continue;
    let scan;
    try {
      scan = await ctx.api.get(`/api/scans/${unit.scanId}`);
    } catch (error) {
      ctx.log.warn('stop', `Scan ${unit.scanId} could not be read: ${error.message}`);
      continue;
    }
    const target = GRACEFUL_PAUSE_STATUSES.has(scan.status)
      ? 'paused'
      : STOPPABLE_SCAN_STATUSES.has(scan.status)
        ? 'stopped'
        : null;
    if (!target) continue;
    try {
      await ctx.api.patch(`/api/scans/${unit.scanId}`, { status: target });
      request.scanIds.push(unit.scanId);
      ctx.log.info('stop', `Scan ${unit.scanId} ${unit.workflow}: ${scan.status} -> ${target}`, {
        scanId: unit.scanId,
        status: target,
      });
    } catch (error) {
      ctx.log.warn('stop', `Scan ${unit.scanId} could not be stopped: ${error.message}`);
    }
  }
  if (state.assessment?.id) {
    try {
      const assessment = await ctx.api.get(`/api/assessments/${state.assessment.id}`);
      if (['pending', 'running'].includes(assessment.status)) {
        await ctx.api.patch(`/api/assessments/${state.assessment.id}`, { status: 'stopped' });
        request.assessmentId = state.assessment.id;
        ctx.log.info('stop', `Assessment ${state.assessment.id}: ${assessment.status} -> stopped`);
      }
    } catch (error) {
      ctx.log.warn('stop', `Assessment ${state.assessment.id} could not be stopped: ${error.message}`);
    }
  }
  writeJsonAtomic(ctx.paths.stopRequest, request);
  ctx.log.info(
    'stop',
    `Stop requested for ${request.scanIds.length} scan(s)${request.assessmentId ? ' and the assessment' : ''}. Re-run the campaign command to resume.`
  );
  return EXIT.complete;
}

export { loadCampaign };
