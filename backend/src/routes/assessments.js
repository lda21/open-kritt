// Security assessments API. An assessment combines completed scans of one
// repository revision (plus imported deterministic tool output) into a
// verified OWASP ASVS 5.0.0 report. The engine does the work; these routes
// create assessments, accept tool output before collection starts, control the
// status and read results. Member scans are only read.

import express, { Router } from 'express';

import { prisma } from '../db.js';
import { assertCodexAccessProgramAvailable } from '../lib/codexAccessProgram.js';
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

export async function createAssessment(tx, input, { assertAvailable = assertModelSelectionAvailable } = {}) {
  const scans = await tx.scan.findMany({
    where: { id: { in: input.scanIds } },
    select: { id: true, status: true, repoFull: true, commitSha: true, configuration: true },
  });
  const target = checkMemberScans(input.scanIds, scans);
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

export async function changeAssessmentStatus(tx, id, requested) {
  const existing = await lockAssessment(tx, id);
  if (!existing) return { kind: 'not-found' };
  if (!assessmentTransitionAllowed(existing.status, requested)) {
    return { kind: 'conflict', error: `Cannot change a ${existing.status} assessment to ${requested}.` };
  }
  if (existing.status === requested) return { kind: 'ok', assessment: existing };
  if (existing.status === 'failed' && requested === 'pending') {
    // Retry: the failed jobs of the current stage run again, except jobs the
    // provider blocked under its cyber-safety policy. Those stay failed (the
    // assessment continues without them), so a blocked request is never resent.
    await tx.assessmentJob.updateMany({
      where: {
        assessmentId: id,
        stage: existing.stage,
        status: 'failed',
        kind: { not: 'plan' },
        OR: [{ error: null }, { NOT: { error: { contains: CYBER_SAFETY_BLOCK_MARKER } } }],
      },
      data: { status: 'pending', availableAt: new Date(), error: null },
    });
  }
  const assessment = await tx.securityAssessment.update({
    where: { id },
    data: { status: requested, updatedAt: new Date(), ...(requested === 'pending' ? { error: null } : {}) },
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
    const [withReport, findingGroups, requirementGroups, jobGroups, toolRuns] = await Promise.all([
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
    ]);
    res.json(
      serializeAssessment(
        { ...row, report: withReport.has(id.toString()) ? {} : null },
        {
          counts: assessmentCounts({ findingGroups, requirementGroups, jobGroups }),
          toolRuns: toolRuns.map(serializeToolRun),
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
        ...(jobKind !== undefined ? { jobKind } : {}),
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
