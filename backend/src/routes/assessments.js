// Security assessments API. An assessment combines completed scans of one
// repository revision (plus imported deterministic tool output) into a
// verified OWASP ASVS 5.0.0 report. The engine does the work; these routes
// create assessments, accept tool output before collection starts, control the
// status and read results. Member scans are only read.

import express, { Router } from 'express';

import { prisma } from '../db.js';
import {
  combinedDeploymentContext,
  launchRecord,
  memberScanBody,
  memberView,
  planLaunchAction,
  relaunchAccessProgram,
  relaunchBody,
  storedLaunch,
  validateLaunchAction,
  validateLaunchRequest,
} from '../lib/assessmentLaunch.js';
import {
  planAssessmentRefresh,
  planIntegrityAcknowledgement,
  refreshAvailability,
  refreshRoundJobFilter,
  validateIntegrityAcknowledgement,
  validateRefreshRequest,
} from '../lib/assessmentRefresh.js';
import { modelCatalogEntry } from '../lib/modelCatalog.js';
import { logger } from '../lib/logger.js';
import { assembleScans } from '../lib/repo.js';
import { RepositoryRefError, resolveRepositoryRef } from '../lib/repositoryRefs.js';
import { insertScan, patchScanIfPresent, prepareScanCreate } from './scans.js';
import { assertCodexAccessProgramAvailable, storedCodexAccessProgram } from '../lib/codexAccessProgram.js';
import { assertModelSelectionAvailable } from '../lib/modelSelection.js';
import { parseJobAuditQuery, serializeJobAuditEvent } from '../lib/jobAudit.js';
import { ValidationError } from '../lib/validation.js';
import {
  assessmentCounts,
  assessmentTransitionAllowed,
  checkMemberScans,
  CYBER_SAFETY_BLOCK_MARKER,
  DELETABLE_ASSESSMENT_STATUSES,
  filterAndSortRequirements,
  initialAssessmentStatus,
  pageEnvelope,
  parseAssessmentListQuery,
  parseFindingQuery,
  parseJobQuery,
  parsePositiveId,
  parseReportFormat,
  parseRequirementQuery,
  sanitizeToolRaw,
  serializeAssessment,
  serializeFinding,
  serializeJob,
  serializeRequirement,
  serializeToolRun,
  TOOL_RUN_ACCEPTING_STATUSES,
  TOOL_RUN_BODY_LIMIT_BYTES,
  ToolContentTooLargeError,
  validateAssessmentCreate,
  validateAssessmentPatch,
  validateToolRunInput,
} from '../lib/assessments.js';

const router = Router();

export const ASSESSMENT_TOOL_RUNS_PATH = '/api/assessments/:id/tool-runs';

// Tool output may be larger than the global JSON limit; this parser runs first
// for the upload route only (the global parser then skips the parsed body).
export const assessmentToolRunBodyParser = [
  express.json({ limit: TOOL_RUN_BODY_LIMIT_BYTES }),
  (err, req, res, next) => {
    if (err?.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Tool output (content) must be at most 10 MiB.' });
    }
    if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON body.' });
    return next(err);
  },
];

const ASSESSMENT_LIST_ORDER = Object.freeze([{ createdAt: 'desc' }, { id: 'desc' }]);
const FINDING_ORDER = Object.freeze([{ rank: { sort: 'asc', nulls: 'last' } }, { id: 'asc' }]);
const TOOL_RUN_SELECT = Object.freeze({
  id: true,
  assessmentId: true,
  toolName: true,
  toolVersion: true,
  category: true,
  inputFormat: true,
  targetDescription: true,
  rawSha256: true,
  rawBytes: true,
  status: true,
  error: true,
  findingCount: true,
  summary: true,
  createdAt: true,
});
// Job lists leave out the filled prompt and the output; GET /:id/jobs/:jobId returns them.
const JOB_LIST_SELECT = Object.freeze({
  id: true,
  assessmentId: true,
  stage: true,
  targetKey: true,
  kind: true,
  target: true,
  status: true,
  attempts: true,
  availableAt: true,
  rateLimitDeferrals: true,
  promptSha256: true,
  error: true,
  rawTokenUsage: true,
  runTimeMs: true,
  model: true,
  harness: true,
  startedAt: true,
  finishedAt: true,
  createdAt: true,
  updatedAt: true,
});
const ASSESSMENT_LIST_SELECT = Object.freeze({
  id: true,
  name: true,
  repoFull: true,
  commitSha: true,
  status: true,
  stage: true,
  scanIds: true,
  asvsLevel: true,
  configuration: true,
  model: true,
  modelProvider: true,
  harness: true,
  thinkingEffort: true,
  error: true,
  createdAt: true,
  updatedAt: true,
  startedAt: true,
  completedAt: true,
});

function routeId(req, res) {
  const id = parsePositiveId(req.params.id);
  if (id === null) res.status(400).json({ error: 'Invalid id.' });
  return id;
}

async function lockAssessment(tx, id) {
  await tx.$queryRaw`SELECT id FROM public.security_assessments WHERE id = ${id} FOR UPDATE`;
  return tx.securityAssessment.findUnique({ where: { id } });
}

async function assessmentExists(id) {
  return Boolean(await prisma.securityAssessment.findUnique({ where: { id }, select: { id: true } }));
}

// Report presence without loading the (possibly large) report JSON.
async function reportFlags(ids) {
  if (!ids.length) return new Set();
  const rows = await prisma.securityAssessment.findMany({
    where: { id: { in: ids }, NOT: { reportMarkdown: null } },
    select: { id: true },
  });
  return new Set(rows.map((row) => row.id.toString()));
}

/** Ranker, model and access-program checks shared by both ways of creating an assessment. */
export async function assertAssessmentReferences(tx, input, { assertAvailable = assertModelSelectionAvailable } = {}) {
  if (input.severityRankerId !== null) {
    const ranker = await tx.severityRanker.findUnique({ where: { id: input.severityRankerId }, select: { id: true } });
    if (!ranker) {
      throw new ValidationError([{ field: 'severityRankerId', message: 'Severity ranker does not exist.' }]);
    }
  }
  const getCatalog = (provider) => tx.modelCatalog.findUnique({ where: { provider } });
  await assertAvailable(input.selection, { getCatalog });
  // Same check as scans: the program must be listed for this Codex model on every connected login.
  await assertCodexAccessProgramAvailable(
    input.codexAccessProgram ?? null,
    [{ field: '', selection: input.selection }],
    {
      getCatalog,
    }
  );
}

export async function createAssessment(tx, input, { assertAvailable = assertModelSelectionAvailable } = {}) {
  const scans = await tx.scan.findMany({
    where: { id: { in: input.scanIds } },
    select: { id: true, status: true, repoFull: true, commitSha: true, configuration: true },
  });
  const target = checkMemberScans(input.scanIds, scans);
  await assertAssessmentReferences(tx, input, { assertAvailable });
  return tx.securityAssessment.create({
    data: {
      name: input.name,
      repoFull: target.repoFull,
      commitSha: target.commitSha,
      status: initialAssessmentStatus(input.autoStart),
      stage: 'collect',
      scanIds: input.scanIds,
      asvsLevel: input.asvsLevel,
      configuration: input.configuration,
      model: input.selection.model,
      modelProvider: input.selection.modelProvider,
      harness: input.selection.harness,
      thinkingEffort: input.selection.thinkingEffort,
    },
  });
}

export async function changeAssessmentStatus(tx, id, requestedStatus) {
  let requested = requestedStatus;
  const existing = await lockAssessment(tx, id);
  if (!existing) return { kind: 'not-found' };
  if (!assessmentTransitionAllowed(existing.status, requested)) {
    return { kind: 'conflict', error: `Cannot change a ${existing.status} assessment to ${requested}.` };
  }
  if (existing.status === requested) return { kind: 'ok', assessment: existing };
  if (existing.status === 'stopped' && requested === 'pending' && storedLaunch(existing.configuration)) {
    // An assessment launched with its scans that was stopped before collecting waits for them again;
    // the engine hands it over once every member scan has completed.
    const jobs = await tx.assessmentJob.count({ where: { assessmentId: id } });
    if (jobs === 0) requested = 'waiting_for_scans';
  }
  if (existing.status === 'failed' && requested === 'pending') {
    // Retry: the failed jobs of the current stage run again, except jobs the
    // provider blocked under its cyber-safety policy. Those stay failed (the
    // assessment continues without them), so a blocked request is never resent.
    // During a refresh round only that round's failed jobs run again (the engine
    // claims only them too): a failed job of the original run would re-validate a
    // finding the round does not target and trip the round's integrity check.
    await tx.assessmentJob.updateMany({
      where: {
        assessmentId: id,
        stage: existing.stage,
        status: 'failed',
        kind: { not: 'plan' },
        OR: [{ error: null }, { NOT: { error: { contains: CYBER_SAFETY_BLOCK_MARKER } } }],
        ...refreshRoundJobFilter(existing.configuration),
      },
      data: { status: 'pending', availableAt: new Date(), error: null },
    });
  }
  if (['stopped', 'failed'].includes(existing.status) && requested === 'pending') {
    // Resuming is the operator's decision that the run can go on (for example after an account
    // was enabled or its usage returned): jobs deferred for a rate limit or an account wait
    // become due now instead of after their remaining backoff (up to 30 minutes).
    const now = new Date();
    await tx.assessmentJob.updateMany({
      where: { assessmentId: id, status: 'pending', kind: { not: 'plan' }, availableAt: { gt: now } },
      data: { availableAt: now },
    });
  }
  const assessment = await tx.securityAssessment.update({
    where: { id },
    data: {
      status: requested,
      updatedAt: new Date(),
      ...(['pending', 'waiting_for_scans'].includes(requested) ? { error: null } : {}),
    },
  });
  return { kind: 'ok', assessment };
}

export async function addToolRun(tx, id, input) {
  const existing = await lockAssessment(tx, id);
  if (!existing) return { kind: 'not-found' };
  const jobs = await tx.assessmentJob.count({ where: { assessmentId: id } });
  if (!TOOL_RUN_ACCEPTING_STATUSES.includes(existing.status) || jobs > 0) {
    return {
      kind: 'conflict',
      error:
        'Tool output can only be added before the assessment starts collecting. Create the assessment with ' +
        'autoStart false, upload tool output, then set its status to pending.',
    };
  }
  const { sanitized, removedCount } = sanitizeToolRaw(input.inputFormat, input.content, {
    category: input.category,
  });
  try {
    const run = await tx.assessmentToolRun.create({
      data: {
        assessmentId: id,
        toolName: input.toolName,
        toolVersion: input.toolVersion,
        category: input.category,
        inputFormat: input.inputFormat,
        targetDescription: input.targetDescription,
        raw: sanitized,
        rawSha256: input.rawSha256,
        rawBytes: input.rawBytes,
        status: 'pending',
        summary: { secret_fields_removed_at_upload: removedCount > 0 },
      },
      select: TOOL_RUN_SELECT,
    });
    await tx.securityAssessment.update({ where: { id }, data: { updatedAt: new Date() } });
    return { kind: 'ok', run };
  } catch {
    // Database errors can quote the arguments; never let tool output reach the logs.
    throw new Error('Storing the tool run failed.');
  }
}

export async function deleteAssessment(tx, id) {
  const existing = await lockAssessment(tx, id);
  if (!existing) return { kind: 'not-found' };
  if (!DELETABLE_ASSESSMENT_STATUSES.includes(existing.status)) {
    return { kind: 'conflict', error: `Cannot delete a ${existing.status} assessment. Stop it first.` };
  }
  const running = await tx.assessmentJob.count({ where: { assessmentId: id, status: 'running' } });
  if (running > 0) return { kind: 'conflict', error: 'Wait for the running assessment job to finish.' };
  await tx.securityAssessment.delete({ where: { id } });
  return { kind: 'ok' };
}

/**
 * Validate a launch request, pin the revision once and prepare every member scan
 * (outside any transaction). Returns what insertLaunch needs.
 */
export async function prepareLaunch(body, { resolveRef = resolveRepositoryRef, prepareScan = prepareScanCreate } = {}) {
  const input = validateAssessmentCreate(body, { requireScanIds: false });
  const launch = validateLaunchRequest(body);
  let commit = null;
  if (launch.repository.kind === 'remote') {
    // Resolve once: every member scan is pinned to this exact commit, never to a moving ref.
    commit = launch.repository.commit;
    if (!commit) {
      try {
        commit = (
          await resolveRef(launch.repository.repository, launch.repository.ref, { kind: launch.repository.refKind })
        ).commit;
      } catch (error) {
        // RepositoryRefError, GitRemoteError and the Azure DevOps credential/allowlist errors carry a
        // code and an HTTP status; their messages never contain the token.
        if (
          error instanceof RepositoryRefError ||
          (typeof error?.code === 'string' && Number.isInteger(error?.status))
        ) {
          throw new ValidationError([{ field: 'repository.ref', message: error.message }]);
        }
        throw error;
      }
    }
  }
  const prepared = [];
  for (const workflowId of launch.workflowIds) {
    try {
      prepared.push(await prepareScan(memberScanBody({ launch, workflowId, commit, body })));
    } catch (error) {
      if (error instanceof ValidationError) {
        throw new ValidationError(error.errors.map((item) => ({ ...item, field: `scan.${item.field}` })));
      }
      throw error;
    }
  }
  const commits = new Set(prepared.map((item) => item.valid.commitSha));
  if (commits.size !== 1 || (commit && !commits.has(commit))) {
    throw new Error('Member scans did not receive one pinned revision.');
  }
  input.configuration.deployment_context = combinedDeploymentContext(
    launch.deploymentText,
    input.configuration.deployment_context
  );
  return { input, launch, commit, prepared };
}

/** Insert the member scans (pending) and the waiting assessment in one transaction. */
export async function insertLaunch(
  tx,
  { input, launch, commit, prepared },
  { assertAvailable, insert = insertScan } = {}
) {
  const workflows = await tx.workflow.findMany({
    where: { id: { in: launch.workflowIds.map((id) => BigInt(id)) } },
    select: { id: true, name: true },
  });
  const byId = new Map(workflows.map((workflow) => [workflow.id.toString(), workflow]));
  const missing = launch.workflowIds.filter((id) => !byId.has(id));
  if (missing.length) {
    throw new ValidationError([{ field: 'workflowIds', message: `Workflow(s) do not exist: ${missing.join(', ')}.` }]);
  }
  await assertAssessmentReferences(tx, input, assertAvailable ? { assertAvailable } : {});
  const scans = [];
  for (const item of prepared) scans.push(await insert(tx, item, 'pending'));
  const target = checkMemberScans(
    scans.map((scan) => BigInt(scan.id)),
    scans,
    { requireCompleted: false }
  );
  return tx.securityAssessment.create({
    data: {
      name: input.name,
      repoFull: target.repoFull,
      commitSha: target.commitSha,
      status: 'waiting_for_scans',
      stage: 'collect',
      scanIds: scans.map((scan) => BigInt(scan.id)),
      asvsLevel: input.asvsLevel,
      configuration: {
        ...input.configuration,
        launch: launchRecord({
          launch,
          commit,
          workflows: launch.workflowIds.map((id) => byId.get(id)),
          scans,
        }),
      },
      model: input.selection.model,
      modelProvider: input.selection.modelProvider,
      harness: input.selection.harness,
      thinkingEffort: input.selection.thinkingEffort,
    },
  });
}

/** Access programs the current Codex catalog lists for a Codex model ([] for other providers). */
async function offeredAccessPrograms(db, { model, modelProvider, harness }) {
  if (modelProvider !== 'codex' || !['codex', 'codex-cli', null, undefined].includes(harness)) return [];
  const catalog = modelCatalogEntry('codex', await db.modelCatalog.findUnique({ where: { provider: 'codex' } }));
  if (catalog.status !== 'ready') return [];
  return catalog.models.find((candidate) => candidate.id === model)?.accessPrograms ?? [];
}

/**
 * Prepare a relaunch of assessment `id`: rebuild its launch request from the stored
 * launch record and one member scan, then run it through prepareLaunch like any launch.
 * Returns {kind: 'not-found'} | {kind: 'conflict', error} | {kind: 'ok', prepared}.
 */
export async function prepareRelaunch(id, rawBody, { db = prisma, prepare = prepareLaunch } = {}) {
  const body = rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody) ? rawBody : {};
  const row = await db.securityAssessment.findUnique({ where: { id } });
  if (!row) return { kind: 'not-found' };
  const launch = storedLaunch(row.configuration);
  if (!launch) {
    return {
      kind: 'conflict',
      error:
        'This assessment has no stored launch (it was created from existing scans), so it cannot be relaunched. ' +
        'Use New assessment instead.',
    };
  }
  const memberIds = [
    ...(Array.isArray(launch.workflows) ? launch.workflows : []).map((item) => parsePositiveId(item?.scan_id)),
    ...(row.scanIds || []),
  ].filter((value) => value !== null);
  const scan = memberIds.length
    ? await db.scan.findFirst({
        where: { id: { in: memberIds } },
        orderBy: { id: 'asc' },
        select: { severityRanker: true, severityRankerMode: true, repoScope: true, extra: true },
      })
    : null;
  if (!scan) {
    return {
      kind: 'conflict',
      error: 'The member scans of this assessment were deleted, so its scan settings cannot be repeated.',
    };
  }
  const codexAccessProgram = relaunchAccessProgram({
    body,
    stored: storedCodexAccessProgram(row.configuration),
    offered: await offeredAccessPrograms(db, row),
  });
  const launchBody = relaunchBody({
    assessment: row,
    scan,
    name: Object.prototype.hasOwnProperty.call(body, 'name') ? body.name : undefined,
    codexAccessProgram,
  });
  return { kind: 'ok', prepared: await prepare(launchBody) };
}

/** Apply a group action (pause, resume, cancel, retry a scan, proceed without a scan) in one transaction. */
export async function applyLaunchAction(tx, id, { action, scanId }, { patchScan = patchScanIfPresent } = {}) {
  const existing = await lockAssessment(tx, id);
  if (!existing) return { kind: 'not-found' };
  const [scans, jobCount] = await Promise.all([
    tx.scan.findMany({ where: { id: { in: existing.scanIds } }, select: { id: true, status: true } }),
    tx.assessmentJob.count({ where: { assessmentId: id } }),
  ]);
  const plan = planLaunchAction({ assessment: existing, scans, jobCount, action, scanId });
  if (plan.kind === 'conflict') return plan;
  if (plan.kind === 'delegate') return changeAssessmentStatus(tx, id, plan.status);
  for (const change of plan.scans) {
    await patchScan(tx, BigInt(change.id), { status: change.status });
  }
  const assessment = await tx.securityAssessment.update({
    where: { id },
    data: { ...plan.assessment, updatedAt: new Date() },
  });
  return { kind: 'ok', assessment };
}

/** Member-scan findings the assessment does not hold yet, and findings their scans have not de-duplicated. */
export async function memberFindingCounts(db, assessment) {
  const scanIds = (assessment.scanIds || []).map((value) => BigInt(value));
  if (!scanIds.length) return { newFindings: 0, undecided: 0 };
  const [row] = await db.$queryRaw`
    SELECT
      count(*) FILTER (
        WHERE v.dedupe_is_canonical IS NOT FALSE
          AND NOT EXISTS (
            SELECT 1 FROM workflows.assessment_findings f
            WHERE f.assessment_id = ${assessment.id}
              AND f.source_kind = 'scan_finding'
              AND f.source_scan_id = v.scan_id
              AND f.source_vulnerability_id = v.id
          )
      )::int AS new_findings,
      count(*) FILTER (WHERE v.dedupe_is_canonical IS NULL)::int AS undecided
    FROM workflows.vulnerabilities v
    WHERE v.scan_id = ANY(${scanIds})`;
  return { newFindings: Number(row?.new_findings ?? 0), undecided: Number(row?.undecided ?? 0) };
}

/** Whether a completed assessment can be refreshed now, and with how many new findings. */
export async function assessmentRefreshAvailability(db, assessment) {
  if (assessment.status !== 'completed') return refreshAvailability({ assessment });
  const [memberScans, counts, modelJobs] = await Promise.all([
    db.scan.findMany({ where: { id: { in: assessment.scanIds } }, select: { id: true, status: true } }),
    memberFindingCounts(db, assessment),
    db.assessmentJob.count({ where: { assessmentId: assessment.id, kind: 'model' } }),
  ]);
  // modelJobs: the jobs already counted against the job limit, so a refresh limit must exceed it.
  return { ...refreshAvailability({ assessment, memberScans, ...counts }), modelJobs };
}

/**
 * Refresh a completed assessment with the findings its member scans gained: only those are
 * de-duplicated, validated, ranked and mapped; the report is regenerated. Model and access
 * program are checked again (fail closed) because the refresh runs new model jobs.
 */
export async function refreshAssessment(
  tx,
  id,
  body,
  { assertAvailable = assertModelSelectionAvailable, availability = assessmentRefreshAvailability } = {}
) {
  const request = validateRefreshRequest(body);
  const existing = await lockAssessment(tx, id);
  if (!existing) return { kind: 'not-found' };
  const [state, modelJobs] = await Promise.all([
    availability(tx, existing),
    tx.assessmentJob.count({ where: { assessmentId: id, kind: 'model' } }),
  ]);
  const plan = planAssessmentRefresh({
    assessment: existing,
    availability: state,
    jobLimit: request.jobLimit,
    modelJobs,
  });
  if (plan.kind !== 'ok') return plan;
  const selection = {
    model: existing.model,
    modelProvider: existing.modelProvider,
    harness: existing.harness,
    thinkingEffort: existing.thinkingEffort,
  };
  const getCatalog = (provider) => tx.modelCatalog.findUnique({ where: { provider } });
  await assertAvailable(selection, { getCatalog });
  await assertCodexAccessProgramAvailable(
    storedCodexAccessProgram(existing.configuration),
    [{ field: '', selection }],
    { getCatalog }
  );
  const assessment = await tx.securityAssessment.update({ where: { id }, data: plan.data });
  return { kind: 'ok', assessment, round: plan.round };
}

/**
 * Acknowledge the failed integrity check of a refresh round (an audited operator decision): the
 * override is recorded on the round, the round's failed report job runs again and the engine
 * completes the round while the losses do not exceed what was acknowledged.
 */
export async function acknowledgeRefreshIntegrity(tx, id, body, { requestId = null, now = new Date() } = {}) {
  const request = validateIntegrityAcknowledgement(body);
  const existing = await lockAssessment(tx, id);
  if (!existing) return { kind: 'not-found' };
  const plan = planIntegrityAcknowledgement({ assessment: existing, request, requestId, now });
  if (plan.kind !== 'ok') return plan;
  await tx.assessmentJob.updateMany({
    where: {
      assessmentId: id,
      stage: 'report',
      status: 'failed',
      kind: { not: 'plan' },
      ...refreshRoundJobFilter(existing.configuration),
    },
    data: { status: 'pending', availableAt: now, error: null },
  });
  const assessment = await tx.securityAssessment.update({ where: { id }, data: plan.data });
  logger.warn(
    {
      assessmentId: String(id),
      round: plan.round,
      acknowledgedBy: plan.override.by,
      requestId,
      counts: plan.override.counts,
    },
    'refresh integrity failure acknowledged by operator'
  );
  return { kind: 'ok', assessment, round: plan.round, override: plan.override };
}

// Member scans of an assessment with progress, plus the scans it proceeded without.
async function assessmentMembers(row) {
  const launch = storedLaunch(row.configuration);
  const excludedIds = (Array.isArray(launch?.excluded) ? launch.excluded : [])
    .map((item) => parsePositiveId(item?.scan_id))
    .filter((value) => value !== null);
  const ids = [...row.scanIds, ...excludedIds.filter((value) => !row.scanIds.includes(value))];
  if (!ids.length) return [];
  try {
    const scans = await assembleScans(
      await prisma.scan.findMany({ where: { id: { in: ids } }, orderBy: { id: 'asc' } })
    );
    const excluded = new Set(excludedIds.map(String));
    return scans.map((scan) => memberView(scan, { excluded: excluded.has(String(scan.id)) }));
  } catch (error) {
    // Member progress is auxiliary: the assessment itself must still load.
    logger.warn({ err: { name: error?.name } }, 'loading assessment member scans failed');
    return null;
  }
}

// POST /api/assessments/launch — create the member scans (one per workflow, one pinned commit)
// and an assessment that starts once they have all completed.
router.post('/launch', async (req, res, next) => {
  try {
    const prepared = await prepareLaunch(req.body);
    const assessment = await prisma.$transaction((tx) => insertLaunch(tx, prepared), { timeout: 60_000 });
    res.status(201).json(serializeAssessment(assessment));
  } catch (e) {
    next(e);
  }
});

// POST /api/assessments/:id/relaunch — {name?, codex_access_program?}: a new assessment (and new
// member scans) from the stored launch of :id, pinned to the same commit. :id is not changed.
router.post('/:id/relaunch', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const result = await prepareRelaunch(id, req.body);
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Assessment not found.' });
    if (result.kind === 'conflict') return res.status(409).json({ error: result.error });
    const assessment = await prisma.$transaction((tx) => insertLaunch(tx, result.prepared), { timeout: 60_000 });
    res.status(201).json(serializeAssessment(assessment));
  } catch (e) {
    next(e);
  }
});

// POST /api/assessments/:id/actions — {action: pause|resume|cancel|retry_scan|proceed_without, scanId?}
router.post('/:id/actions', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const request = validateLaunchAction(req.body);
    const result = await prisma.$transaction((tx) => applyLaunchAction(tx, id, request), { timeout: 30_000 });
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Assessment not found.' });
    if (result.kind === 'conflict') return res.status(409).json({ error: result.error });
    res.json(serializeAssessment({ ...result.assessment, report: result.assessment.report ? {} : null }));
  } catch (e) {
    next(e);
  }
});

// POST /api/assessments/:id/refresh — {jobLimit?}: fold the findings the member scans gained into a
// completed assessment. Only new findings cost model jobs; earlier results are kept.
router.post('/:id/refresh', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const result = await prisma.$transaction((tx) => refreshAssessment(tx, id, req.body), { timeout: 30_000 });
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Assessment not found.' });
    if (result.kind === 'conflict') return res.status(409).json({ error: result.error });
    res.json(serializeAssessment({ ...result.assessment, report: result.assessment.report ? {} : null }));
  } catch (e) {
    next(e);
  }
});

// POST /api/assessments/:id/refresh-integrity/acknowledge — {reason, acknowledgedBy}: accept the
// losses a failed refresh integrity check reported, so the round completes (recorded and audited).
router.post('/:id/refresh-integrity/acknowledge', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const result = await prisma.$transaction(
      (tx) => acknowledgeRefreshIntegrity(tx, id, req.body, { requestId: req.id ? String(req.id) : null }),
      { timeout: 30_000 }
    );
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Assessment not found.' });
    if (result.kind === 'conflict') return res.status(409).json({ error: result.error });
    res.json(serializeAssessment({ ...result.assessment, report: result.assessment.report ? {} : null }));
  } catch (e) {
    next(e);
  }
});

// POST /api/assessments
router.post('/', async (req, res, next) => {
  try {
    const input = validateAssessmentCreate(req.body);
    const assessment = await prisma.$transaction((tx) => createAssessment(tx, input));
    res.status(201).json(serializeAssessment(assessment));
  } catch (e) {
    next(e);
  }
});

// GET /api/assessments?status=&page=&pageSize=
router.get('/', async (req, res, next) => {
  try {
    const { status, pagination } = parseAssessmentListQuery(req.query);
    const where = status ? { status } : {};
    const [totalItems, rows] = await Promise.all([
      prisma.securityAssessment.count({ where }),
      prisma.securityAssessment.findMany({
        where,
        orderBy: ASSESSMENT_LIST_ORDER,
        skip: pagination.skip,
        take: pagination.pageSize,
        select: ASSESSMENT_LIST_SELECT,
      }),
    ]);
    const withReport = await reportFlags(rows.map((row) => row.id));
    const items = rows.map((row) =>
      serializeAssessment({ ...row, report: withReport.has(row.id.toString()) ? {} : null })
    );
    res.json(pageEnvelope(items, totalItems, pagination));
  } catch (e) {
    next(e);
  }
});

// GET /api/assessments/:id — with stage, finding/requirement counts, job statistics and tool runs.
router.get('/:id', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const row = await prisma.securityAssessment.findUnique({ where: { id }, select: ASSESSMENT_LIST_SELECT });
    if (!row) return res.status(404).json({ error: 'Assessment not found.' });
    const [withReport, findingGroups, requirementGroups, jobGroups, toolRuns, members, refresh] = await Promise.all([
      reportFlags([id]),
      prisma.assessmentFinding.groupBy({
        by: ['validationVerdict', 'isCanonical'],
        where: { assessmentId: id },
        _count: { _all: true },
      }),
      prisma.assessmentRequirement.groupBy({ by: ['status'], where: { assessmentId: id }, _count: { _all: true } }),
      prisma.assessmentJob.groupBy({
        by: ['stage', 'kind', 'status'],
        where: { assessmentId: id },
        _count: { _all: true },
        _sum: { attempts: true, runTimeMs: true },
      }),
      prisma.assessmentToolRun.findMany({
        where: { assessmentId: id },
        orderBy: { id: 'asc' },
        select: TOOL_RUN_SELECT,
      }),
      assessmentMembers(row),
      assessmentRefreshAvailability(prisma, row).catch((error) => {
        // Auxiliary, like the member list: the assessment itself must still load.
        logger.warn({ err: { name: error?.name } }, 'checking assessment refresh availability failed');
        return null;
      }),
    ]);
    res.json(
      serializeAssessment(
        { ...row, report: withReport.has(id.toString()) ? {} : null },
        {
          counts: assessmentCounts({ findingGroups, requirementGroups, jobGroups }),
          toolRuns: toolRuns.map(serializeToolRun),
          members,
          refresh,
        }
      )
    );
  } catch (e) {
    next(e);
  }
});

// PATCH /api/assessments/:id — {status}: running|pending -> stopped, stopped -> pending, failed -> pending.
router.patch('/:id', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const requested = validateAssessmentPatch(req.body);
    const result = await prisma.$transaction((tx) => changeAssessmentStatus(tx, id, requested));
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Assessment not found.' });
    if (result.kind === 'conflict') return res.status(409).json({ error: result.error });
    res.json(serializeAssessment({ ...result.assessment, report: result.assessment.report ? {} : null }));
  } catch (e) {
    next(e);
  }
});

// DELETE /api/assessments/:id — completed, failed or stopped assessments only. Member scans are untouched.
router.delete('/:id', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const result = await prisma.$transaction((tx) => deleteAssessment(tx, id));
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Assessment not found.' });
    if (result.kind === 'conflict') return res.status(409).json({ error: result.error });
    res.status(204).end();
  } catch (e) {
    next(e);
  }
});

// POST /api/assessments/:id/tool-runs — {toolName, toolVersion, category, format, target, content}.
router.post('/:id/tool-runs', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    let input;
    try {
      input = validateToolRunInput(req.body);
    } catch (error) {
      if (error instanceof ToolContentTooLargeError) return res.status(413).json({ error: error.message });
      throw error;
    }
    const result = await prisma.$transaction((tx) => addToolRun(tx, id, input), { timeout: 60_000 });
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Assessment not found.' });
    if (result.kind === 'conflict') return res.status(409).json({ error: result.error });
    res.status(201).json(serializeToolRun(result.run));
  } catch (e) {
    next(e);
  }
});

// GET /api/assessments/:id/tool-runs
router.get('/:id/tool-runs', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    if (!(await assessmentExists(id))) return res.status(404).json({ error: 'Assessment not found.' });
    const runs = await prisma.assessmentToolRun.findMany({
      where: { assessmentId: id },
      orderBy: { id: 'asc' },
      select: TOOL_RUN_SELECT,
    });
    res.json(runs.map(serializeToolRun));
  } catch (e) {
    next(e);
  }
});

// GET /api/assessments/:id/findings?verdict=&sourceKind=&findingClass=&includeDuplicates=&page=&pageSize=
router.get('/:id/findings', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const { where, pagination } = parseFindingQuery(id, req.query);
    if (!(await assessmentExists(id))) return res.status(404).json({ error: 'Assessment not found.' });
    const [totalItems, rows] = await Promise.all([
      prisma.assessmentFinding.count({ where }),
      prisma.assessmentFinding.findMany({
        where,
        orderBy: FINDING_ORDER,
        skip: pagination.skip,
        take: pagination.pageSize,
      }),
    ]);
    res.json(pageEnvelope(rows.map(serializeFinding), totalItems, pagination));
  } catch (e) {
    next(e);
  }
});

// GET /api/assessments/:id/requirements?status=&reason=&chapter=&page=&pageSize= (natural ASVS order)
router.get('/:id/requirements', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const { pagination, ...filters } = parseRequirementQuery(req.query);
    if (!(await assessmentExists(id))) return res.status(404).json({ error: 'Assessment not found.' });
    // At most 345 rows (ASVS level 3), so natural ordering happens here.
    const rows = filterAndSortRequirements(
      await prisma.assessmentRequirement.findMany({ where: { assessmentId: id } }),
      filters
    );
    const page = rows.slice(pagination.skip, pagination.skip + pagination.pageSize);
    res.json(pageEnvelope(page.map(serializeRequirement), rows.length, pagination));
  } catch (e) {
    next(e);
  }
});

// GET /api/assessments/:id/jobs?stage=&status=&kind=&page=&pageSize=
router.get('/:id/jobs', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const { where, pagination } = parseJobQuery(id, req.query);
    if (!(await assessmentExists(id))) return res.status(404).json({ error: 'Assessment not found.' });
    const [totalItems, rows] = await Promise.all([
      prisma.assessmentJob.count({ where }),
      prisma.assessmentJob.findMany({
        where,
        orderBy: { id: 'asc' },
        skip: pagination.skip,
        take: pagination.pageSize,
        select: JOB_LIST_SELECT,
      }),
    ]);
    res.json(
      pageEnvelope(
        rows.map((row) => serializeJob(row)),
        totalItems,
        pagination
      )
    );
  } catch (e) {
    next(e);
  }
});

// GET /api/assessments/:id/jobs/:jobId — includes the filled prompt and the checked output.
router.get('/:id/jobs/:jobId', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const jobId = parsePositiveId(req.params.jobId);
    if (jobId === null) return res.status(400).json({ error: 'Invalid id.' });
    const job = await prisma.assessmentJob.findFirst({ where: { id: jobId, assessmentId: id } });
    if (!job) return res.status(404).json({ error: 'Job not found.' });
    res.json(serializeJob(job, { detail: true }));
  } catch (e) {
    next(e);
  }
});

// GET /api/assessments/:id/audit-events — engine job audit trail for assessment jobs.
const VERIFICATION_AUDIT_JOB_KIND = 'assessment_verification';
router.get('/:id/audit-events', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const { jobId, jobKind, event, cursor, limit, order } = parseJobAuditQuery(req.query);
    if (!(await assessmentExists(id))) return res.status(404).json({ error: 'Assessment not found.' });
    const rows = await prisma.jobAuditEvent.findMany({
      where: {
        assessmentId: id,
        ...(jobId !== undefined ? { jobId } : {}),
        // Verification runs (second opinions) have their own job ids; they stay out of the
        // assessment timeline unless asked for by job kind.
        ...(jobKind !== undefined ? { jobKind } : { jobKind: { not: VERIFICATION_AUDIT_JOB_KIND } }),
        ...(event !== undefined ? { event } : {}),
        ...(cursor !== undefined ? { id: order === 'desc' ? { lt: cursor } : { gt: cursor } } : {}),
      },
      orderBy: [{ id: order }],
      take: limit + 1,
    });
    const hasMore = rows.length > limit;
    const page = hasMore ? rows.slice(0, limit) : rows;
    res.json({
      items: page.map(serializeJobAuditEvent),
      nextCursor: hasMore ? page[page.length - 1].id.toString() : null,
      limit,
      order,
    });
  } catch (e) {
    next(e);
  }
});

// GET /api/assessments/:id/report?format=json|markdown
router.get('/:id/report', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const format = parseReportFormat(req.query);
    const row = await prisma.securityAssessment.findUnique({
      where: { id },
      select: format === 'markdown' ? { reportMarkdown: true, status: true } : { report: true, status: true },
    });
    if (!row) return res.status(404).json({ error: 'Assessment not found.' });
    const content = format === 'markdown' ? row.reportMarkdown : row.report;
    if (content === null || content === undefined) {
      return res.status(409).json({ error: `The report is not available yet (assessment is ${row.status}).` });
    }
    if (format === 'markdown') {
      res.type('text/markdown; charset=utf-8');
      return res.send(content);
    }
    res.json(content);
  } catch (e) {
    next(e);
  }
});

export default router;
