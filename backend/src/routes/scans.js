import { Prisma } from '@prisma/client';
import { ZipArchive } from 'archiver';
import { Router } from 'express';
import { Readable } from 'node:stream';
import { prisma } from '../db.js';
import {
  validateScan,
  validateScanJobLimit,
  validateModelOverrides,
  validateProspectiveScanRuntimeSettings,
  ValidationError,
} from '../lib/validation.js';
import { pinAzureDevOpsRevisions } from '../lib/scanRevisions.js';
import { assembleScans, assembleScan } from '../lib/repo.js';
import { repoDisplayName, serializeVulnerability } from '../lib/serialize.js';
import { SCAN_STATUSES, extractExtraKeys } from '../lib/constants.js';
import { localRepoNames } from '../lib/localRepos.js';
import { assertModelSelectionAvailable } from '../lib/modelSelection.js';
import {
  assertCodexAccessProgramAvailable,
  CODEX_ACCESS_PROGRAM_KEY,
  hasCodexAccessProgramInput,
  scanModelSelections,
  storedCodexAccessProgram,
  validateCodexAccessProgram,
  withoutCodexAccessProgram,
} from '../lib/codexAccessProgram.js';
import { lockWorkflowForScan } from '../lib/workflowLocks.js';
import { lockPostScriptForScan } from '../lib/postScriptLocks.js';
import { lockAgentSkillForScan } from '../lib/agentSkillLocks.js';
import { lockScanForMutation } from '../lib/scanLocks.js';
import {
  CONTINUATION_MODES,
  estimateContinuationJobs,
  jobLimitOutcome,
  keptUnitRetries,
  planScanContinuation,
} from '../lib/scanContinuation.js';
import {
  RETRYABLE_SCAN_STATUSES,
  classifyGivenUpUnits,
  loadGivenUpUnits,
  planUnitRetry,
  supersedeGivenUpUnits,
} from '../lib/scanUnitRetry.js';
import { listScanJobAuditEvents, parseJobAuditQuery } from '../lib/jobAudit.js';
import {
  createFindingExport,
  createFindingExportLimiter,
  FINDING_EXPORT_STATUSES,
  findingExportAvailability,
  FindingExportBusyError,
  FindingExportSourceTooLargeError,
  FindingExportTooLargeError,
  FindingExportTooManyFindingsError,
  FindingExportTooManyRelatedRecordsError,
  MAX_FINDING_EXPORT_FINDINGS,
  MAX_FINDING_EXPORT_RELATED_RECORDS,
  MAX_FINDING_EXPORT_SOURCE_BYTES,
  MAX_FINDING_EXPORT_SOURCE_RECORD_BYTES,
} from '../lib/findingExport.js';

const router = Router();
const runFindingExport = createFindingExportLimiter();
const DELETABLE_SCAN_STATUSES = new Set(['completed', 'stopped', 'failed', 'paused']);
export const ACTIVE_SCAN_STATUSES = ['prewarming_cache', 'running', 'post_processing'];
export const SCAN_LAUNCH_POLICIES = ['immediate', 'queue'];
export const DEFAULT_SCAN_PAGE_SIZE = 6;
export const MAX_SCAN_PAGE_SIZE = 100;
export const SCAN_LIST_ORDER = Object.freeze([{ updatedAt: 'desc' }, { id: 'desc' }]);
const USER_STATUS_TRANSITIONS = Object.freeze({
  queued: new Set(['stopped']),
  pending: new Set(['stopped']),
  prewarming_cache: new Set(['paused', 'stopped']),
  running: new Set(['paused', 'stopped']),
  rate_limited: new Set(['stopped']),
  paused: new Set(['pending', 'stopped']),
  post_processing: new Set(['paused', 'stopped']),
  completed: new Set(),
  stopped: new Set(['pending']),
  failed: new Set(['pending']),
});

function paginationInteger(value) {
  if (Array.isArray(value) || typeof value === 'object' || !/^\d+$/.test(String(value ?? ''))) return null;
  const number = Number(value);
  return Number.isSafeInteger(number) && number > 0 ? number : null;
}

export function scanListPagination(query = {}) {
  const enabled = query.page !== undefined || query.pageSize !== undefined;
  if (!enabled) return null;

  const page = query.page === undefined ? 1 : paginationInteger(query.page);
  const pageSize = query.pageSize === undefined ? DEFAULT_SCAN_PAGE_SIZE : paginationInteger(query.pageSize);
  const errors = [];
  if (page === null) errors.push({ field: 'page', message: 'Page must be a positive integer.' });
  if (pageSize === null || pageSize > MAX_SCAN_PAGE_SIZE) {
    errors.push({ field: 'pageSize', message: `Page size must be between 1 and ${MAX_SCAN_PAGE_SIZE}.` });
  }
  if (errors.length) throw new ValidationError(errors);

  return { page, pageSize, skip: (page - 1) * pageSize };
}

function invalidScanTransition(current, requested) {
  const error = new Error(`Cannot change a ${current} scan to ${requested}.`);
  error.status = 409;
  return error;
}

export function scanLaunchDecision(body, activeScanCount) {
  const hasCamelCase = Object.prototype.hasOwnProperty.call(body || {}, 'launchPolicy');
  const hasSnakeCase = Object.prototype.hasOwnProperty.call(body || {}, 'launch_policy');
  const launchPolicy = hasCamelCase ? body.launchPolicy : hasSnakeCase ? body.launch_policy : undefined;

  if (launchPolicy === undefined) {
    return activeScanCount > 0 ? { kind: 'choice-required' } : { kind: 'ready', status: 'pending' };
  }
  if (!SCAN_LAUNCH_POLICIES.includes(launchPolicy)) {
    throw new ValidationError([
      {
        field: 'launchPolicy',
        message: `Launch policy must be one of: ${SCAN_LAUNCH_POLICIES.join(', ')}.`,
      },
    ]);
  }
  return { kind: 'ready', status: launchPolicy === 'queue' ? 'queued' : 'pending' };
}

export async function deleteScanOwnedData(tx, scanId) {
  const vulnerabilities = await tx.vulnerability.findMany({
    where: { scanId },
    select: { id: true },
  });
  const vulnerabilityIds = vulnerabilities.map((vulnerability) => vulnerability.id);

  await tx.triage.deleteMany({ where: { vulnerabilityId: { in: vulnerabilityIds } } });
  await tx.vulnerabilityEnrichment.deleteMany({ where: { scanId } });
  await tx.stepMetadata.deleteMany({ where: { scanId } });
  await tx.postProcessMetadata.deleteMany({ where: { scanId } });
  await tx.jobAuditEvent.deleteMany({ where: { scanId } });
  await tx.vulnerability.deleteMany({ where: { scanId } });
  await tx.stepResult.deleteMany({ where: { scanId } });
  await tx.scan.delete({ where: { id: scanId } });
}

export async function serializedScanVulnerabilities(
  scanId,
  { includeDuplicates = false, maxFindings = null, maxRelatedRecords = null, db = prisma } = {}
) {
  const bounded = Number.isSafeInteger(maxFindings) && maxFindings > 0;
  const relatedBounded = Number.isSafeInteger(maxRelatedRecords) && maxRelatedRecords > 0;
  const where = includeDuplicates
    ? { scanId }
    : { scanId, OR: [{ dedupeIsCanonical: true }, { dedupeIsCanonical: null }] };
  const vulns = await db.vulnerability.findMany({
    where,
    orderBy: [{ rank: 'asc' }, { id: 'asc' }],
    ...(bounded ? { take: maxFindings + 1 } : {}),
  });
  if (bounded && vulns.length > maxFindings) throw new FindingExportTooManyFindingsError(maxFindings);
  const vulnerabilityIds = vulns.map((vulnerability) => vulnerability.id);
  const enrichments = await db.vulnerabilityEnrichment.findMany({
    where: { scanId, vulnerabilityId: { in: vulnerabilityIds } },
    orderBy: [{ id: 'asc' }],
    ...(relatedBounded ? { take: maxRelatedRecords + 1 } : {}),
  });
  if (relatedBounded && enrichments.length > maxRelatedRecords) {
    throw new FindingExportTooManyRelatedRecordsError(maxRelatedRecords, 'post-processing records');
  }
  const enrichmentsByVulnerability = new Map();
  for (const enrichment of enrichments) {
    const key = enrichment.vulnerabilityId.toString();
    if (!enrichmentsByVulnerability.has(key)) enrichmentsByVulnerability.set(key, []);
    enrichmentsByVulnerability.get(key).push(enrichment);
  }
  const duplicateIdsByCanonical = new Map();
  const duplicates = includeDuplicates
    ? vulns
    : await db.vulnerability.findMany({
        where: {
          scanId,
          dedupeIsCanonical: false,
          dedupeCanonicalId: { in: vulnerabilityIds },
        },
        select: { id: true, dedupeIsCanonical: true, dedupeCanonicalId: true },
        orderBy: [{ id: 'asc' }],
        ...(relatedBounded ? { take: maxRelatedRecords + 1 } : {}),
      });
  if (relatedBounded && duplicates.length > maxRelatedRecords) {
    throw new FindingExportTooManyRelatedRecordsError(maxRelatedRecords, 'duplicate records');
  }
  for (const vulnerability of duplicates) {
    if (vulnerability.dedupeIsCanonical !== false || !vulnerability.dedupeCanonicalId) continue;
    const key = vulnerability.dedupeCanonicalId.toString();
    if (!duplicateIdsByCanonical.has(key)) duplicateIdsByCanonical.set(key, []);
    duplicateIdsByCanonical.get(key).push(vulnerability.id);
  }
  return vulns.map((vulnerability) =>
    serializeVulnerability(vulnerability, {
      enrichments: enrichmentsByVulnerability.get(vulnerability.id.toString()) || [],
      duplicateIds: duplicateIdsByCanonical.get(vulnerability.id.toString()) || [],
    })
  );
}

export async function findingExportSourceProfile(scanId, { db = prisma } = {}) {
  const [profile] = await db.$queryRaw(
    Prisma.sql`
      WITH canonical AS (
        SELECT
          id,
          COALESCE(octet_length(json_answer::text), 0) +
          COALESCE(octet_length(post_script_answer::text), 0) +
          COALESCE(octet_length(comments), 0) +
          COALESCE(octet_length(dedupe_reason), 0) +
          COALESCE(octet_length(bounty_rank_response::text), 0) +
          COALESCE(octet_length(bounty_rank_reasoning), 0) +
          COALESCE(octet_length(rank_root_bug), 0) +
          COALESCE(octet_length(bounty_rank_missing_from_prompt), 0) AS bytes
        FROM workflows.vulnerabilities
        WHERE scan_id = ${scanId} AND dedupe_is_canonical IS DISTINCT FROM FALSE
      ),
      enrichment AS (
        SELECT
          COALESCE(octet_length(e.post_script_name), 0) +
          COALESCE(octet_length(e.result::text), 0) +
          COALESCE(octet_length(e.stub_explanation), 0) AS bytes
        FROM workflows.vulnerability_enrichments e
        INNER JOIN canonical c ON c.id = e.vulnerability_id
      ),
      duplicate AS (
        SELECT v.id
        FROM workflows.vulnerabilities v
        INNER JOIN canonical c ON c.id = v.dedupe_canonical_id
        WHERE v.scan_id = ${scanId} AND v.dedupe_is_canonical = FALSE
      )
      SELECT
        (SELECT COUNT(*) FROM canonical) AS "findingCount",
        (SELECT COUNT(*) FROM enrichment) AS "enrichmentCount",
        (SELECT COUNT(*) FROM duplicate) AS "duplicateCount",
        (SELECT COALESCE(SUM(bytes), 0) FROM canonical) +
          (SELECT COALESCE(SUM(bytes), 0) FROM enrichment) AS "totalBytes",
        GREATEST(
          (SELECT COALESCE(MAX(bytes), 0) FROM canonical),
          (SELECT COALESCE(MAX(bytes), 0) FROM enrichment)
        ) AS "largestRecordBytes"
    `
  );
  return {
    findingCount: BigInt(profile?.findingCount ?? 0),
    enrichmentCount: BigInt(profile?.enrichmentCount ?? 0),
    duplicateCount: BigInt(profile?.duplicateCount ?? 0),
    totalBytes: BigInt(profile?.totalBytes ?? 0),
    largestRecordBytes: BigInt(profile?.largestRecordBytes ?? 0),
  };
}

export async function lockScanConfigurationResources(tx, { workflowId, postScriptIds, agentSkillIds }) {
  await lockWorkflowForScan(tx, workflowId);
  for (const postScriptId of [...postScriptIds].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    await lockPostScriptForScan(tx, postScriptId);
  }
  for (const agentSkillId of [...agentSkillIds].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    await lockAgentSkillForScan(tx, agentSkillId);
  }
}

export function requiredScanExtraKeys(workflow, workflowSteps = [], postScripts = []) {
  const declared = Array.isArray(workflow?.extra) ? workflow.extra : [];
  const workflowPromptKeys = workflowSteps.flatMap((step) => extractExtraKeys(step?.content));
  const postScriptPromptKeys = postScripts.flatMap((postScript) => extractExtraKeys(postScript?.content));
  return [...new Set([...declared, ...workflowPromptKeys, ...postScriptPromptKeys])];
}

function modelOverrideSelection(configuration) {
  return {
    model: configuration.model,
    modelProvider: configuration.model_provider ?? configuration.modelProvider,
    harness: configuration.harness,
    thinkingEffort: configuration.thinking_effort ?? configuration.thinkingEffort,
  };
}

async function assertSelectionAvailable(assertAvailable, selection, fieldPrefix = '') {
  try {
    await assertAvailable(selection);
  } catch (error) {
    if (!(error instanceof ValidationError) || !fieldPrefix) throw error;
    throw new ValidationError(
      error.errors.map((item) => ({
        ...item,
        field: `${fieldPrefix}.${item.field}`,
      }))
    );
  }
}

export async function assertModelOverridesAvailable(modelOverrides, assertAvailable) {
  const checked = new Set();
  for (const [depth, configuration] of Object.entries(modelOverrides || {})) {
    const selection = modelOverrideSelection(configuration);
    const signature = JSON.stringify(selection);
    if (checked.has(signature)) continue;
    checked.add(signature);
    await assertSelectionAvailable(assertAvailable, selection, `model_overrides.${depth}`);
  }
}

export async function validateScanRuntimeUpdate(body, current, { assertAvailable, allowedDepths = null } = {}) {
  const runtime = validateProspectiveScanRuntimeSettings(body, current, { allowedDepths });
  if (!runtime.selection && !runtime.postProcessingSelection && runtime.modelOverrides === null) return {};
  if (typeof assertAvailable !== 'function') {
    throw new TypeError('Runtime model availability validation requires a transaction-aware checker.');
  }
  const data = {};
  if (runtime.selection) {
    await assertSelectionAvailable(assertAvailable, runtime.selection);
    Object.assign(data, {
      model: runtime.selection.model,
      modelProvider: runtime.selection.modelProvider,
      harness: runtime.selection.harness,
      thinkingEffort: runtime.selection.thinkingEffort,
    });
  }
  if (
    runtime.postProcessingSelection &&
    JSON.stringify(runtime.postProcessingSelection) !== JSON.stringify(runtime.selection)
  ) {
    await assertSelectionAvailable(assertAvailable, runtime.postProcessingSelection, 'post_processing');
  }
  if (Object.prototype.hasOwnProperty.call(runtime.data, 'postProcessingThinkingEffort')) {
    data.postProcessingThinkingEffort = runtime.data.postProcessingThinkingEffort;
  }
  for (const key of ['postProcessingModel', 'postProcessingModelProvider', 'postProcessingHarness']) {
    if (Object.prototype.hasOwnProperty.call(runtime.data, key)) data[key] = runtime.data[key];
  }
  if (runtime.modelOverrides !== null) {
    await assertModelOverridesAvailable(runtime.modelOverrides, assertAvailable);
    data.modelOverrides = runtime.modelOverrides;
  }
  return data;
}

function transactionModelAvailabilityChecker(tx, options = {}) {
  return (selection) =>
    assertModelSelectionAvailable(selection, {
      ...options,
      getCatalog: (provider) => tx.modelCatalog.findUnique({ where: { provider } }),
    });
}

async function scanWorkflowDepths(tx, workflowId) {
  const workflow = await tx.workflow.findUnique({ where: { id: workflowId }, select: { stepIds: true } });
  if (!workflow) {
    throw new ValidationError([{ field: 'workflowId', message: 'Workflow does not exist.' }]);
  }
  if (!workflow.stepIds?.length) return [];
  const steps = await tx.step.findMany({
    where: { id: { in: workflow.stepIds } },
    select: { depth: true },
  });
  return [...new Set(steps.map((step) => step.depth))];
}

export async function patchScanIfPresent(tx, scanId, body, { assertAvailable, availabilityOptions } = {}) {
  await lockScanForMutation(tx, scanId);
  const existing = await tx.scan.findUnique({ where: { id: scanId } });
  if (!existing) return { kind: 'not-found' };

  const data = {};
  if (
    Object.prototype.hasOwnProperty.call(body, 'jobLimit') ||
    Object.prototype.hasOwnProperty.call(body, 'job_limit')
  ) {
    data.jobLimit = validateScanJobLimit(body.jobLimit ?? body.job_limit);
  }
  if (Object.prototype.hasOwnProperty.call(body, 'status')) {
    const status = body.status;
    if (!status || !SCAN_STATUSES.includes(status)) {
      throw new ValidationError([{ field: 'status', message: `Status must be one of: ${SCAN_STATUSES.join(', ')}.` }]);
    }
    if (status !== existing.status && !USER_STATUS_TRANSITIONS[existing.status]?.has(status)) {
      throw invalidScanTransition(existing.status, status);
    }
    data.status = status;
    if (status === 'pending' && existing.status !== 'pending') {
      // Nullable Prisma JSON fields distinguish SQL NULL from the JSON scalar
      // `null`. Scan reasoning is either an object or SQL NULL; storing a JSON
      // scalar here breaks engine-side nested warning updates. The continuation history
      // (written by POST /:id/continue) is kept; the engine records the run's outcome again.
      const continuations = jobLimitOutcome(existing)?.continuations ?? [];
      const kept = { ...keptUnitRetries(existing), ...(continuations.length ? { continuations } : {}) };
      data.reasoning = Object.keys(kept).length ? kept : Prisma.DbNull;
      data.lastResumedAt = new Date();
    }
  }

  const availabilityChecker = assertAvailable || transactionModelAvailabilityChecker(tx, availabilityOptions);
  const hasModelOverrides =
    Object.prototype.hasOwnProperty.call(body, 'model_overrides') ||
    Object.prototype.hasOwnProperty.call(body, 'modelOverrides');
  const allowedDepths = hasModelOverrides ? await scanWorkflowDepths(tx, existing.workflowId) : null;
  const runtimeData = await validateScanRuntimeUpdate(body, existing, {
    assertAvailable: availabilityChecker,
    allowedDepths,
  });
  const postProcessingConfigurationKeys = {
    postProcessingModel: 'post_processing_model',
    postProcessingModelProvider: 'post_processing_model_provider',
    postProcessingHarness: 'post_processing_harness',
    postProcessingThinkingEffort: 'post_processing_thinking_effort',
  };
  if (
    Object.keys(postProcessingConfigurationKeys).some((key) => Object.prototype.hasOwnProperty.call(runtimeData, key))
  ) {
    const configuration = {
      ...(existing.configuration && typeof existing.configuration === 'object' && !Array.isArray(existing.configuration)
        ? existing.configuration
        : {}),
    };
    for (const [runtimeKey, configurationKey] of Object.entries(postProcessingConfigurationKeys)) {
      if (!Object.prototype.hasOwnProperty.call(runtimeData, runtimeKey)) continue;
      const value = runtimeData[runtimeKey];
      if (value === null) delete configuration[configurationKey];
      else configuration[configurationKey] = value;
      delete runtimeData[runtimeKey];
    }
    data.configuration = configuration;
  }
  await applyCodexAccessProgramUpdate(tx, { body, existing, runtimeData, data });
  Object.assign(data, runtimeData);
  if (Object.keys(data).length === 0) {
    throw new ValidationError([{ field: 'scan', message: 'Provide a status or runtime setting to update.' }]);
  }

  const scan = await tx.scan.update({ where: { id: scanId }, data });
  return { kind: 'updated', scan };
}

// Validates a requested access-program change, and re-validates the stored
// program whenever the scan's models change, so a scan can never be left with a
// program that the catalog does not list for one of its Codex models.
async function applyCodexAccessProgramUpdate(tx, { body, existing, runtimeData, data }) {
  const requested = hasCodexAccessProgramInput(body);
  const configuration =
    data.configuration ??
    (existing.configuration && typeof existing.configuration === 'object' && !Array.isArray(existing.configuration)
      ? existing.configuration
      : {});
  const program = requested ? validateCodexAccessProgram(body) : storedCodexAccessProgram(configuration);
  const modelsChanged =
    data.configuration !== undefined ||
    ['model', 'modelProvider', 'harness', 'modelOverrides'].some((key) =>
      Object.prototype.hasOwnProperty.call(runtimeData, key)
    );
  if (program && (requested || modelsChanged)) {
    const main = {
      model: runtimeData.model ?? existing.model,
      modelProvider: runtimeData.modelProvider ?? existing.modelProvider,
      harness: runtimeData.harness ?? existing.harness,
    };
    const postProcessing = {
      model: configuration.post_processing_model ?? main.model,
      modelProvider: configuration.post_processing_model_provider ?? main.modelProvider,
      harness: configuration.post_processing_harness ?? main.harness,
    };
    await assertCodexAccessProgramAvailable(
      program,
      scanModelSelections({
        main,
        postProcessing,
        modelOverrides: runtimeData.modelOverrides ?? existing.modelOverrides,
      }),
      { getCatalog: (provider) => tx.modelCatalog.findUnique({ where: { provider } }) }
    );
  }
  if (requested) {
    data.configuration = {
      ...withoutCodexAccessProgram(configuration),
      ...(program ? { [CODEX_ACCESS_PROGRAM_KEY]: program } : {}),
    };
  }
}

// The stored access program must still be listed for every Codex model the scan runs; a scan
// whose program is no longer offered is refused here (and would fail closed in the engine).
async function assertStoredAccessProgram(tx, scan) {
  const configuration =
    scan.configuration && typeof scan.configuration === 'object' && !Array.isArray(scan.configuration)
      ? scan.configuration
      : {};
  const program = storedCodexAccessProgram(configuration);
  if (!program) return;
  const main = { model: scan.model, modelProvider: scan.modelProvider, harness: scan.harness };
  await assertCodexAccessProgramAvailable(
    program,
    scanModelSelections({
      main,
      postProcessing: {
        model: configuration.post_processing_model ?? main.model,
        modelProvider: configuration.post_processing_model_provider ?? main.modelProvider,
        harness: configuration.post_processing_harness ?? main.harness,
      },
      modelOverrides: scan.modelOverrides,
    }),
    { getCatalog: (provider) => tx.modelCatalog.findUnique({ where: { provider } }) }
  );
}

async function runningScanJobs(tx, scanId) {
  const [steps, postProcess] = await Promise.all([
    tx.stepMetadata.count({ where: { scanId, status: 'running' } }),
    tx.postProcessMetadata.count({ where: { scanId, status: 'running' } }),
  ]);
  return steps + postProcess;
}

/** Workflow steps and per-step output counts of a scan, for the continuation estimate. */
export async function scanStepStatistics(db, scan) {
  const workflow = await db.workflow.findUnique({ where: { id: scan.workflowId }, select: { stepIds: true } });
  const steps = workflow?.stepIds?.length
    ? await db.step.findMany({
        where: { id: { in: workflow.stepIds } },
        select: { id: true, name: true, depth: true, consumesAll: true },
      })
    : [];
  const [jobs, results] = await Promise.all([
    db.$queryRaw`
      SELECT step_id, count(DISTINCT (coalesce(prev_id, 0), coalesce(prev_table, ''), coalesce(repeat_run, 1)))::int
             AS completed_jobs
      FROM workflows.step_metadata
      WHERE scan_id = ${scan.id} AND status = 'completed' AND coalesce(kind, 'step') = 'step'
      GROUP BY step_id`,
    db.$queryRaw`
      SELECT step_id, count(*)::int AS results
      FROM workflows.step_results
      WHERE scan_id = ${scan.id}
      GROUP BY step_id`,
  ]);
  const stepStats = {};
  for (const row of jobs) stepStats[String(row.step_id)] = { completedJobs: row.completed_jobs, results: 0 };
  for (const row of results) {
    const entry = stepStats[String(row.step_id)] ?? { completedJobs: 0, results: 0 };
    entry.results = row.results;
    stepStats[String(row.step_id)] = entry;
  }
  return {
    steps: steps.map((step) => ({
      id: String(step.id),
      name: step.name,
      depth: step.depth,
      consumeAll: Boolean(step.consumesAll),
    })),
    stepStats,
  };
}

/** What continuing the scan would do: the units left unstarted and an estimate of the jobs. */
export async function scanContinuationPreview(db, scan) {
  const outcome = jobLimitOutcome(scan);
  if (!outcome?.reached) return { outcome, estimate: null };
  const statistics = await scanStepStatistics(db, scan);
  return {
    outcome,
    estimate: estimateContinuationJobs({ ...statistics, notStartedBySteps: outcome.notStartedBySteps }),
  };
}

const has = (body, key) => Object.prototype.hasOwnProperty.call(body, key);

/**
 * The job limit and mode of a continue request. Either {jobLimit} (the new limit) or
 * {runToCompletion: true, maxJobs}: run until no work remains, never past maxJobs jobs in total.
 * Both count the jobs already started; a continued scan always has a limit.
 */
export function continuationRequest(body = {}) {
  const runToCompletion = body.runToCompletion ?? body.run_to_completion;
  if (runToCompletion !== undefined && typeof runToCompletion !== 'boolean') {
    throw new ValidationError([{ field: 'runToCompletion', message: 'runToCompletion must be true or false.' }]);
  }
  const hasLimit = has(body, 'jobLimit') || has(body, 'job_limit');
  if (runToCompletion) {
    if (hasLimit) {
      throw new ValidationError([
        { field: 'jobLimit', message: 'Give maxJobs (the hard cap) to run to completion, not a jobLimit.' },
      ]);
    }
    const maxJobs = validateScanJobLimit(body.maxJobs ?? body.max_jobs, 'maxJobs');
    if (maxJobs === null) {
      throw new ValidationError([
        {
          field: 'maxJobs',
          message: 'Running to completion needs a hard cap: the most jobs in total, including those already started.',
        },
      ]);
    }
    return { jobLimit: maxJobs, mode: CONTINUATION_MODES.runToCompletion };
  }
  if (!hasLimit) {
    throw new ValidationError([
      { field: 'jobLimit', message: 'Give the new job limit (the total including the jobs already started).' },
    ]);
  }
  const jobLimit = validateScanJobLimit(body.jobLimit ?? body.job_limit);
  if (jobLimit === null) {
    throw new ValidationError([{ field: 'jobLimit', message: 'A continued scan needs a job limit.' }]);
  }
  return { jobLimit, mode: CONTINUATION_MODES.jobLimit };
}

/**
 * Continue a scan its job limit cut: raise the limit and return it to `pending`. Only the units
 * the limit left unstarted (and what they lead to) run; nothing completed or given up reruns.
 */
export async function continueScan(tx, scanId, body, { checkAccessProgram = assertStoredAccessProgram } = {}) {
  await lockScanForMutation(tx, scanId);
  const scan = await tx.scan.findUnique({ where: { id: scanId } });
  if (!scan) return { kind: 'not-found' };
  const { jobLimit, mode } = continuationRequest(body);
  const plan = planScanContinuation({ scan, jobLimit, mode, runningJobs: await runningScanJobs(tx, scanId) });
  if (plan.kind !== 'ok') return plan;
  await checkAccessProgram(tx, scan);
  const updated = await tx.scan.update({ where: { id: scanId }, data: plan.data });
  return { kind: 'ok', scan: updated, continuation: plan.entry };
}

/** Units the scan gave up on: those a retry would run again and those it never touches (refused). */
export async function scanUnitRetryPreview(db, scan) {
  const { retryable, refused, retryableBySteps } = classifyGivenUpUnits(await loadGivenUpUnits(db, scan.id));
  const sample = (units) =>
    units.slice(0, 50).map((unit) => ({
      stepId: unit.stepId,
      stepName: unit.stepName,
      depth: unit.depth,
      prevId: unit.prevId,
      attempts: unit.attempts,
      error: unit.error,
    }));
  return {
    retryable: retryable.length,
    refused: refused.length,
    retryableBySteps,
    retryableUnits: sample(retryable),
    refusedUnits: sample(refused),
    jobsStarted: Number(scan.jobsStarted ?? 0),
    jobLimit: scan.jobLimit ?? null,
    retryAllowed: RETRYABLE_SCAN_STATUSES.includes(scan.status) && retryable.length > 0,
  };
}

/**
 * Retry the units a completed or stopped scan gave up on after their retries (`unit_failed`):
 * their given-up rows are marked superseded and the scan returns to `pending`, so the engine runs
 * them again. Refused units and units blocked by the provider's safety policy are never retried.
 * The stored access program is checked again (fail closed); `jobLimit` may raise the limit.
 */
export async function retryFailedUnits(tx, scanId, body = {}, { checkAccessProgram = assertStoredAccessProgram } = {}) {
  await lockScanForMutation(tx, scanId);
  const scan = await tx.scan.findUnique({ where: { id: scanId } });
  if (!scan) return { kind: 'not-found' };
  const hasLimit =
    Object.prototype.hasOwnProperty.call(body, 'jobLimit') || Object.prototype.hasOwnProperty.call(body, 'job_limit');
  let jobLimit;
  if (hasLimit) {
    jobLimit = validateScanJobLimit(body.jobLimit ?? body.job_limit);
    if (jobLimit === null) {
      throw new ValidationError([
        { field: 'jobLimit', message: 'Give a job limit, or leave it out to keep the current one.' },
      ]);
    }
  }
  const units = await loadGivenUpUnits(tx, scanId);
  const plan = planUnitRetry({ scan, units, jobLimit, runningJobs: await runningScanJobs(tx, scanId) });
  if (plan.kind !== 'ok') return plan;
  await checkAccessProgram(tx, scan);
  const superseded = await supersedeGivenUpUnits(tx, scanId, plan.retryable);
  const updated = await tx.scan.update({ where: { id: scanId }, data: plan.data });
  return { kind: 'ok', scan: updated, retry: { ...plan.entry, superseded_rows: superseded } };
}

export async function deleteScanIfSafe(tx, scanId) {
  await lockScanForMutation(tx, scanId);
  const existing = await tx.scan.findUnique({ where: { id: scanId } });
  if (!existing) return { kind: 'not-found' };
  if (!DELETABLE_SCAN_STATUSES.has(existing.status)) {
    return { kind: 'not-terminal', status: existing.status };
  }

  const [runningStepCount, runningPostProcessCount] = await Promise.all([
    tx.stepMetadata.count({ where: { scanId, status: 'running' } }),
    tx.postProcessMetadata.count({ where: { scanId, status: 'running' } }),
  ]);
  if (runningStepCount > 0 || runningPostProcessCount > 0) {
    return { kind: 'in-use', runningStepCount, runningPostProcessCount };
  }

  await deleteScanOwnedData(tx, scanId);
  return { kind: 'deleted' };
}

// GET /api/scans?status=running
router.get('/', async (req, res, next) => {
  try {
    const { status } = req.query;
    const where = {};
    if (status === 'running') where.status = { in: ACTIVE_SCAN_STATUSES };
    else if (status && status !== 'all') where.status = status;
    const pagination = scanListPagination(req.query);
    if (!pagination) {
      const scans = await prisma.scan.findMany({ where, orderBy: SCAN_LIST_ORDER });
      return res.json(await assembleScans(scans));
    }

    const [totalItems, runningCount, scans] = await Promise.all([
      prisma.scan.count({ where }),
      prisma.scan.count({ where: { status: { in: ACTIVE_SCAN_STATUSES } } }),
      prisma.scan.findMany({
        where,
        orderBy: SCAN_LIST_ORDER,
        skip: pagination.skip,
        take: pagination.pageSize,
      }),
    ]);
    const items = await assembleScans(scans);
    res.json({
      items,
      page: pagination.page,
      pageSize: pagination.pageSize,
      totalItems,
      totalPages: Math.max(1, Math.ceil(totalItems / pagination.pageSize)),
      startIndex: pagination.skip,
      endIndex: pagination.skip + items.length,
      runningCount,
    });
  } catch (e) {
    next(e);
  }
});

// GET /api/scans/:id
router.get('/:id', async (req, res, next) => {
  try {
    const scan = await prisma.scan.findUnique({ where: { id: BigInt(req.params.id) } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    res.json(await assembleScan(scan));
  } catch (e) {
    next(e);
  }
});

// GET /api/scans/:id/vulnerabilities — ranked findings for a scan.
router.get('/:id/vulnerabilities', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const scan = await prisma.scan.findUnique({ where: { id } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    const includeDuplicates = req.query.includeDuplicates === '1' || req.query.includeDuplicates === 'true';
    res.json(await serializedScanVulnerabilities(id, { includeDuplicates }));
  } catch (e) {
    next(e);
  }
});

// GET /api/scans/:id/audit-events — append-only engine job audit trail.
// Optional filters: jobId, jobKind, event; keyset pagination via cursor/limit/order.
router.get('/:id/audit-events', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const filters = parseJobAuditQuery(req.query);
    const scan = await prisma.scan.findUnique({ where: { id }, select: { id: true } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    res.json(await listScanJobAuditEvents(prisma, id, filters));
  } catch (e) {
    next(e);
  }
});

// GET /api/scans/:id/export — canonical findings from a terminal scan.
router.get('/:id/export', async (req, res, next) => {
  try {
    await runFindingExport(async () => {
      const id = BigInt(req.params.id);
      const scan = await prisma.scan.findUnique({
        where: { id },
        select: {
          id: true,
          status: true,
          repoFull: true,
          repoKind: true,
          workflowId: true,
          postScriptId: true,
          insertedAt: true,
          updatedAt: true,
        },
      });
      if (!scan) return res.status(404).json({ error: 'Scan not found.' });
      if (!FINDING_EXPORT_STATUSES.includes(scan.status)) {
        const availability = findingExportAvailability(scan, 0);
        return res.status(409).json({ error: availability.message });
      }

      const sourceProfile = await findingExportSourceProfile(id);
      const findingCount = Number(sourceProfile.findingCount);
      const availability = findingExportAvailability(scan, findingCount);
      if (!availability.ready) return res.status(409).json({ error: availability.message });
      if (findingCount > MAX_FINDING_EXPORT_FINDINGS) {
        throw new FindingExportTooManyFindingsError(MAX_FINDING_EXPORT_FINDINGS);
      }
      if (sourceProfile.enrichmentCount > BigInt(MAX_FINDING_EXPORT_RELATED_RECORDS)) {
        throw new FindingExportTooManyRelatedRecordsError(
          MAX_FINDING_EXPORT_RELATED_RECORDS,
          'post-processing records'
        );
      }
      if (sourceProfile.duplicateCount > BigInt(MAX_FINDING_EXPORT_RELATED_RECORDS)) {
        throw new FindingExportTooManyRelatedRecordsError(MAX_FINDING_EXPORT_RELATED_RECORDS, 'duplicate records');
      }
      if (sourceProfile.totalBytes > BigInt(MAX_FINDING_EXPORT_SOURCE_BYTES)) {
        throw new FindingExportSourceTooLargeError(MAX_FINDING_EXPORT_SOURCE_BYTES, 'finding data');
      }
      if (sourceProfile.largestRecordBytes > BigInt(MAX_FINDING_EXPORT_SOURCE_RECORD_BYTES)) {
        throw new FindingExportSourceTooLargeError(MAX_FINDING_EXPORT_SOURCE_RECORD_BYTES, 'finding record');
      }

      const [workflow, postScript, findings] = await Promise.all([
        prisma.workflow.findUnique({ where: { id: scan.workflowId }, select: { name: true } }),
        prisma.postScript.findUnique({ where: { id: scan.postScriptId }, select: { name: true } }),
        serializedScanVulnerabilities(id, {
          maxFindings: MAX_FINDING_EXPORT_FINDINGS,
          maxRelatedRecords: MAX_FINDING_EXPORT_RELATED_RECORDS,
        }),
      ]);
      const exportScan = {
        id: scan.id.toString(),
        status: scan.status,
        repoDisplay: repoDisplayName(scan.repoFull, scan.repoKind),
        repoKind: scan.repoKind ?? 'remote',
        workflowId: scan.workflowId.toString(),
        workflowName: workflow?.name ?? null,
        postScriptName: postScript?.name ?? null,
        findings: findingCount,
        insertedAt: scan.insertedAt,
        updatedAt: scan.updatedAt,
      };
      const bundle = createFindingExport(exportScan, findings);
      const archiveDate = new Date(exportScan.updatedAt || Date.now());
      const archive = new ZipArchive({ zlib: { level: 6 } });
      archive.on('warning', (warning) => {
        if (warning.code !== 'ENOENT' && !res.destroyed) res.destroy(warning);
      });
      archive.on('error', (archiveError) => {
        if (!res.destroyed) res.destroy(archiveError);
      });
      req.on('aborted', () => archive.abort());

      res.status(200);
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', `attachment; filename="${bundle.filename}"`);
      res.setHeader('Cache-Control', 'no-store');
      archive.pipe(res);
      for (const file of bundle.files) {
        // The generator defers creating each bounded string until archiver asks
        // for that entry, rather than retaining the complete export in memory.
        const content = Readable.from(
          (function* findingExportFileContent() {
            yield file.content();
          })()
        );
        archive.append(content, {
          name: `${bundle.root}/${file.path}`,
          date: archiveDate,
          mode: 0o644,
        });
      }
      try {
        await archive.finalize();
      } catch (archiveError) {
        if (!res.destroyed) res.destroy(archiveError);
      }
    });
  } catch (e) {
    if (
      e instanceof FindingExportTooLargeError ||
      e instanceof FindingExportTooManyFindingsError ||
      e instanceof FindingExportTooManyRelatedRecordsError ||
      e instanceof FindingExportSourceTooLargeError
    ) {
      return res.status(413).json({ error: e.message });
    }
    if (e instanceof FindingExportBusyError) {
      res.setHeader('Retry-After', String(e.retryAfterSeconds));
      return res.status(429).json({ error: e.message });
    }
    next(e);
  }
});

/**
 * Validate a scan create request and check its model selections against the
 * catalogs (outside any transaction). Returns what insertScan needs.
 */
export async function prepareScanCreate(body, { pinRevisions = pinAzureDevOpsRevisions } = {}) {
  // Azure DevOps sources are pinned to their full commit SHA here.
  const valid = await pinRevisions(validateScan(body, { localNames: localRepoNames() }));
  await assertModelSelectionAvailable(valid);
  await assertSelectionAvailable(assertModelSelectionAvailable, valid.postProcessingSelection, 'post_processing');
  const codexAccessProgram = validateCodexAccessProgram(body, valid.configuration);
  await assertCodexAccessProgramAvailable(
    codexAccessProgram,
    scanModelSelections({
      main: valid,
      postProcessing: valid.postProcessingSelection,
      modelOverrides: valid.modelOverrides,
    }),
    { getCatalog: (provider) => prisma.modelCatalog.findUnique({ where: { provider } }) }
  );
  // Access-program keys are never taken from the raw configuration: only the
  // value validated against the catalog above is stored.
  const configurationObject = withoutCodexAccessProgram(valid.configuration);
  const configuredPostScriptIds = [
    ...new Set(
      [
        `${valid.postScriptId}`,
        ...(Array.isArray(configurationObject.post_script_ids)
          ? configurationObject.post_script_ids
          : Array.isArray(configurationObject.post_scripts)
            ? configurationObject.post_scripts
            : []
        ).map((id) => `${id}`),
      ].filter((id) => id.trim() !== '')
    ),
  ];
  const invalidPostScriptIds = configuredPostScriptIds.filter((id) => !/^\d+$/.test(id));
  const queryPostScriptIds = configuredPostScriptIds.filter((id) => /^\d+$/.test(id));
  const requestedAgentSkills =
    body?.agentSkillIds ??
    body?.agent_skill_ids ??
    configurationObject.agent_skill_ids ??
    configurationObject.agent_skills ??
    [];
  const configuredAgentSkillIds = [
    ...new Set(
      (Array.isArray(requestedAgentSkills)
        ? requestedAgentSkills
        : typeof requestedAgentSkills === 'string'
          ? requestedAgentSkills.split(',')
          : []
      )
        .map((item) => (item && typeof item === 'object' ? item.id : item))
        .map((id) => `${id}`.trim())
        .filter(Boolean)
    ),
  ];
  const invalidAgentSkillIds = configuredAgentSkillIds.filter((id) => !/^\d+$/.test(id));
  const queryAgentSkillIds = configuredAgentSkillIds.filter((id) => /^\d+$/.test(id));

  return {
    valid,
    codexAccessProgram,
    configurationObject,
    configuredPostScriptIds,
    invalidPostScriptIds,
    queryPostScriptIds,
    configuredAgentSkillIds,
    invalidAgentSkillIds,
    queryAgentSkillIds,
  };
}

/** Insert a prepared scan with the given status inside a transaction (workflow, post-script and skill checks). */
export async function insertScan(tx, prepared, status) {
  const {
    valid,
    codexAccessProgram,
    configurationObject,
    configuredPostScriptIds,
    invalidPostScriptIds,
    queryPostScriptIds,
    configuredAgentSkillIds,
    invalidAgentSkillIds,
    queryAgentSkillIds,
  } = prepared;
  await lockScanConfigurationResources(tx, {
    workflowId: BigInt(valid.workflowId),
    postScriptIds: queryPostScriptIds.map((id) => BigInt(id)),
    agentSkillIds: queryAgentSkillIds.map((id) => BigInt(id)),
  });
  const [workflow, postScripts, agentSkills] = await Promise.all([
    tx.workflow.findUnique({ where: { id: BigInt(valid.workflowId) } }),
    tx.postScript.findMany({ where: { id: { in: queryPostScriptIds.map((id) => BigInt(id)) } } }),
    tx.agentSkill.findMany({ where: { id: { in: queryAgentSkillIds.map((id) => BigInt(id)) } } }),
  ]);
  const postScriptMap = new Map(postScripts.map((ps) => [ps.id.toString(), ps]));
  const agentSkillMap = new Map(agentSkills.map((skill) => [skill.id.toString(), skill]));
  const missingPostScriptIds = queryPostScriptIds.filter((id) => !postScriptMap.has(id));
  const missingAgentSkillIds = queryAgentSkillIds.filter((id) => !agentSkillMap.has(id));
  const postScript = postScriptMap.get(`${valid.postScriptId}`);
  const errors = [];
  if (!workflow) errors.push({ field: 'workflowId', message: 'Workflow does not exist.' });
  if (!postScript) errors.push({ field: 'postScriptId', message: 'Post-script does not exist.' });
  if (invalidPostScriptIds.length)
    errors.push({
      field: 'postScriptIds',
      message: `Post-script id(s) are invalid: ${invalidPostScriptIds.join(', ')}.`,
    });
  if (missingPostScriptIds.length)
    errors.push({
      field: 'postScriptIds',
      message: `Post-script(s) do not exist: ${missingPostScriptIds.join(', ')}.`,
    });
  if (invalidAgentSkillIds.length)
    errors.push({
      field: 'agentSkillIds',
      message: `Agent skill id(s) are invalid: ${invalidAgentSkillIds.join(', ')}.`,
    });
  if (missingAgentSkillIds.length)
    errors.push({
      field: 'agentSkillIds',
      message: `Agent skill(s) do not exist: ${missingAgentSkillIds.join(', ')}.`,
    });
  if (errors.length) throw new ValidationError(errors);

  // The selected workflow and post-scripts declare which extra.<key> values
  // their prompts expect. Derive workflow keys from the steps (authoritative)
  // unioned with the stored array, so this also supports workflows saved before
  // the extra field existed. Every selected-config key must be supplied.
  const wfSteps = workflow.stepIds?.length
    ? await tx.step.findMany({ where: { id: { in: workflow.stepIds } }, select: { content: true, depth: true } })
    : [];
  validateModelOverrides(valid.modelOverrides, { allowedDepths: wfSteps.map((step) => step.depth) });
  await assertModelOverridesAvailable(valid.modelOverrides, transactionModelAvailabilityChecker(tx));
  const selectedPostScripts = queryPostScriptIds.map((id) => postScriptMap.get(id));
  const expectedExtra = requiredScanExtraKeys(workflow, wfSteps, selectedPostScripts);
  const providedExtra = valid.extra && typeof valid.extra === 'object' ? valid.extra : {};
  const missingExtra = expectedExtra.filter((k) => {
    const v = providedExtra[k];
    return v === undefined || v === null || (typeof v === 'string' && v.trim() === '');
  });
  if (missingExtra.length) {
    throw new ValidationError(
      missingExtra.map((k) => ({
        field: `extra.${k}`,
        message: `Extra value "${k}" is required by the selected workflow or post-scripts.`,
      }))
    );
  }
  // Keep only the keys the selected workflow and post-scripts expect.
  const extra = {};
  for (const k of expectedExtra) extra[k] = providedExtra[k];

  // Structured dependencies for the engine; the legacy text[] keeps the addresses/names.
  const dependenciesDetail = valid.dependencies.map((d) => ({
    kind: d.kind,
    repo_full: d.repoFull,
    commit_sha: d.commitSha,
  }));

  return tx.scan.create({
    data: {
      workflowId: workflow.id,
      postScriptId: postScript.id,
      repoFull: valid.repoFull,
      repoKind: valid.repoKind,
      commitSha: valid.commitSha,
      repoScope: valid.repoScope,
      dependencies: valid.dependencies.map((d) => d.repoFull),
      dependenciesDetail,
      agentSkillIds: queryAgentSkillIds.map((id) => BigInt(id)),
      configuration: {
        ...configurationObject,
        post_script_ids: configuredPostScriptIds,
        agent_skill_ids: configuredAgentSkillIds,
        post_processing_thinking_effort: valid.postProcessingThinkingEffort,
        ...(codexAccessProgram ? { [CODEX_ACCESS_PROGRAM_KEY]: codexAccessProgram } : {}),
        ...(valid.postProcessingModelOverride
          ? {
              post_processing_model: valid.postProcessingSelection.model,
              post_processing_model_provider: valid.postProcessingSelection.modelProvider,
              post_processing_harness: valid.postProcessingSelection.harness,
            }
          : {}),
      },
      model: valid.model,
      modelProvider: valid.modelProvider,
      harness: valid.harness,
      thinkingEffort: valid.thinkingEffort,
      modelOverrides: valid.modelOverrides,
      severityRanker: valid.severityRanker,
      severityRankerMode: valid.severityRankerMode,
      status,
      jobLimit: valid.jobLimit,
      // Legacy JSON column retained for existing schema compatibility; scan columns are authoritative.
      config: {},
      // scopes must include files, lines.
      scopes: { files: [], lines: [] },
      extra: expectedExtra.length ? extra : null,
    },
  });
}

// POST /api/scans — create a scan now or place it behind active scans.
router.post('/', async (req, res, next) => {
  try {
    const prepared = await prepareScanCreate(req.body);
    const activeScanCount = await prisma.scan.count({ where: { status: { in: ACTIVE_SCAN_STATUSES } } });
    const launchDecision = scanLaunchDecision(req.body, activeScanCount);
    if (launchDecision.kind === 'choice-required') {
      return res.status(409).json({
        error: 'Another scan is running. Choose whether to start immediately or queue this scan.',
        code: 'scan_launch_policy_required',
        errors: [
          {
            field: 'launchPolicy',
            message: 'Choose whether to start immediately or queue this scan.',
          },
        ],
      });
    }

    const created = await prisma.$transaction((tx) => insertScan(tx, prepared, launchDecision.status));
    res.status(201).json(await assembleScan(created));
  } catch (e) {
    next(e);
  }
});

// PATCH /api/scans/:id — update status and/or runtime settings.
router.patch('/:id', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const body = req.body || {};
    const result = await prisma.$transaction((tx) => patchScanIfPresent(tx, id, body));
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Scan not found.' });
    res.json(await assembleScan(result.scan));
  } catch (e) {
    next(e);
  }
});

// GET /api/scans/:id/continuation — units the job limit left unstarted and an estimate of the jobs
// continuing would start.
router.get('/:id/continuation', async (req, res, next) => {
  try {
    const scan = await prisma.scan.findUnique({ where: { id: BigInt(req.params.id) } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    res.json(await scanContinuationPreview(prisma, scan));
  } catch (e) {
    next(e);
  }
});

// POST /api/scans/:id/continue — {jobLimit} or {runToCompletion: true, maxJobs}: run the units a
// completed or stopped scan's job limit left unstarted, up to the new limit, or until no work remains
// within the hard cap maxJobs. Completed units and units given up after retries or provider refusals
// never rerun.
router.post('/:id/continue', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const result = await prisma.$transaction((tx) => continueScan(tx, id, req.body || {}));
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Scan not found.' });
    if (result.kind === 'conflict') return res.status(409).json({ error: result.error });
    res.json(await assembleScan(result.scan));
  } catch (e) {
    next(e);
  }
});

// GET /api/scans/:id/failed-units — units the scan gave up on after their retries: how many a retry
// would run again, and the refused ones it never retries.
router.get('/:id/failed-units', async (req, res, next) => {
  try {
    const scan = await prisma.scan.findUnique({ where: { id: BigInt(req.params.id) } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    res.json(await scanUnitRetryPreview(prisma, scan));
  } catch (e) {
    next(e);
  }
});

// POST /api/scans/:id/retry-failed-units — {jobLimit?}: run the units a completed or stopped scan gave
// up on after their retries again. Units refused by the provider (or blocked by its safety policy) are
// never retried.
router.post('/:id/retry-failed-units', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const result = await prisma.$transaction((tx) => retryFailedUnits(tx, id, req.body || {}));
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Scan not found.' });
    if (result.kind === 'conflict') return res.status(409).json({ error: result.error });
    res.json(await assembleScan(result.scan));
  } catch (e) {
    next(e);
  }
});

// DELETE /api/scans/:id
router.delete('/:id', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const result = await prisma.$transaction((tx) => deleteScanIfSafe(tx, id));
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Scan not found.' });
    if (result.kind === 'not-terminal') {
      return res.status(409).json({
        error: `Cannot delete a ${result.status} scan. Stop it and wait for active work to finish first.`,
      });
    }
    if (result.kind === 'in-use') {
      return res.status(409).json({ error: 'Cannot delete: the engine is still writing scan results.' });
    }
    res.status(204).end();
  } catch (e) {
    next(e);
  }
});

export default router;
