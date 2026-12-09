// Verification runs API (second opinions on assessment findings); see
// src/lib/assessmentVerifications.js for the rules. Mounted under /api/assessments.
//
//   POST /:id/verification-runs/preview          what a run would verify (counts and finding ids)
//   POST /:id/verification-runs                  create a run (requires confirmCount from the preview)
//   GET  /:id/verification-runs                  runs with live progress
//   GET  /:id/verification-runs/:runId           one run with live progress
//   POST /:id/verification-runs/:runId/actions   {action: stop|resume}
//   GET  /:id/verifications?runId=&agreement=&status=&findingId=&page=&pageSize=
//   GET  /:id/verifications/:verificationId      one result with the checked output and prompt
//
// Nothing here writes to the assessment, its findings or its jobs.

import { Router } from 'express';

import { prisma } from '../db.js';
import { pageEnvelope, parsePagination, parsePositiveId } from '../lib/assessments.js';
import {
  orderTargets,
  parseVerificationQuery,
  planRunAction,
  planVerificationRun,
  primarySelection,
  runCreateData,
  runProgress,
  serializeFindingVerification,
  serializeVerificationRun,
  TARGET_SELECT,
  targetWhere,
  validateRunAction,
  validateVerificationRequest,
  verificationPreview,
  verificationRowsData,
  VERIFICATION_REFUSAL_MARKER,
} from '../lib/assessmentVerifications.js';
import { assertCodexAccessProgramAvailable, storedCodexAccessProgram } from '../lib/codexAccessProgram.js';
import { assertModelSelectionAvailable } from '../lib/modelSelection.js';

const router = Router();

// Result lists leave out the filled prompt; GET /:id/verifications/:verificationId returns it.
const VERIFICATION_LIST_SELECT = Object.freeze({
  id: true,
  runId: true,
  assessmentId: true,
  findingId: true,
  provider: true,
  model: true,
  accessProgram: true,
  originalVerdict: true,
  originalImpactLevel: true,
  originalCwe: true,
  status: true,
  verdict: true,
  agreement: true,
  secondImpactLevel: true,
  levelRationale: true,
  levelAgreement: true,
  levelDelta: true,
  levelIssue: true,
  validation: true,
  attempts: true,
  availableAt: true,
  rateLimitDeferrals: true,
  error: true,
  runTimeMs: true,
  startedAt: true,
  finishedAt: true,
});

function routeId(req, res, name = 'id') {
  const id = parsePositiveId(req.params[name]);
  if (id === null) res.status(400).json({ error: 'Invalid id.' });
  return id;
}

async function lockAssessment(tx, id) {
  await tx.$queryRaw`SELECT id FROM public.security_assessments WHERE id = ${id} FOR UPDATE`;
  return tx.securityAssessment.findUnique({ where: { id } });
}

/** The same availability checks as scans and assessments: fail closed on model and access program. */
export async function assertSecondModelAvailable(
  tx,
  request,
  { assertAvailable = assertModelSelectionAvailable } = {}
) {
  const getCatalog = (provider) => tx.modelCatalog.findUnique({ where: { provider } });
  await assertAvailable(request.selection, { getCatalog });
  await assertCodexAccessProgramAvailable(request.accessProgram, [{ field: '', selection: request.selection }], {
    getCatalog,
  });
}

async function loadTargets(db, assessmentId, filter) {
  return orderTargets(
    await db.assessmentFinding.findMany({ where: targetWhere(assessmentId, filter), select: TARGET_SELECT })
  );
}

export async function previewVerification(db, id, body) {
  const request = validateVerificationRequest(body);
  const assessment = await db.securityAssessment.findUnique({ where: { id } });
  if (!assessment) return { kind: 'not-found' };
  const targets = await loadTargets(db, id, request.filter);
  const plan = planVerificationRun({
    assessment,
    primary: primarySelection(assessment, storedCodexAccessProgram(assessment.configuration)),
    request: { ...request, confirmCount: targets.length },
    targets,
  });
  return {
    kind: 'ok',
    preview: {
      ...verificationPreview({ assessment, request, targets }),
      blocker: plan.kind === 'ok' ? null : plan.error,
    },
  };
}

export async function createVerificationRun(tx, id, body, { assertAvailable } = {}) {
  const request = validateVerificationRequest(body, { requireConfirmCount: true });
  const assessment = await lockAssessment(tx, id);
  if (!assessment) return { kind: 'not-found' };
  const targets = await loadTargets(tx, id, request.filter);
  const plan = planVerificationRun({
    assessment,
    primary: primarySelection(assessment, storedCodexAccessProgram(assessment.configuration)),
    request,
    targets,
  });
  if (plan.kind !== 'ok') return plan;
  await assertSecondModelAvailable(tx, request, assertAvailable ? { assertAvailable } : {});
  const run = await tx.assessmentVerificationRun.create({ data: runCreateData({ assessment, request, targets }) });
  await tx.assessmentFindingVerification.createMany({ data: verificationRowsData({ run, targets }) });
  return { kind: 'ok', run, preview: plan.preview };
}

export async function applyRunAction(tx, assessmentId, runId, body, { assertAvailable } = {}) {
  const { action } = validateRunAction(body);
  await tx.$queryRaw`SELECT id FROM workflows.assessment_verification_runs WHERE id = ${runId} FOR UPDATE`;
  const run = await tx.assessmentVerificationRun.findFirst({ where: { id: runId, assessmentId } });
  if (!run) return { kind: 'not-found' };
  const plan = planRunAction(run, action);
  if (plan.kind !== 'ok') return plan;
  if (plan.resetFailed) {
    // Resuming runs new model requests: the model and access program are checked again (fail closed).
    await assertSecondModelAvailable(
      tx,
      {
        selection: {
          model: run.model,
          modelProvider: run.modelProvider,
          harness: run.harness,
          thinkingEffort: run.thinkingEffort,
        },
        accessProgram: run.accessProgram,
      },
      assertAvailable ? { assertAvailable } : {}
    );
    // Failed jobs run again; refused jobs never do (the provider refused them).
    await tx.assessmentFindingVerification.updateMany({
      where: {
        runId,
        status: 'failed',
        OR: [{ error: null }, { NOT: { error: { contains: VERIFICATION_REFUSAL_MARKER } } }],
      },
      data: { status: 'pending', availableAt: new Date(), error: null },
    });
    const now = new Date();
    await tx.assessmentFindingVerification.updateMany({
      where: { runId, status: 'pending', availableAt: { gt: now } },
      data: { availableAt: now },
    });
  }
  const updated = await tx.assessmentVerificationRun.update({
    where: { id: runId },
    data: { status: plan.status, updatedAt: new Date(), ...(plan.status === 'pending' ? { error: null } : {}) },
  });
  return { kind: 'ok', run: updated };
}

async function progressFor(runIds) {
  if (!runIds.length) return new Map();
  const groups = await prisma.assessmentFindingVerification.groupBy({
    by: ['runId', 'status', 'agreement', 'originalImpactLevel', 'secondImpactLevel', 'levelAgreement'],
    where: { runId: { in: runIds } },
    _count: { _all: true },
  });
  const byRun = new Map();
  for (const group of groups) {
    const key = group.runId.toString();
    if (!byRun.has(key)) byRun.set(key, []);
    byRun.get(key).push(group);
  }
  return new Map(runIds.map((id) => [id.toString(), runProgress(byRun.get(id.toString()) ?? [])]));
}

function sendResult(res, result, onOk) {
  if (result.kind === 'not-found') return res.status(404).json({ error: 'Not found.' });
  if (result.kind === 'conflict') {
    return res.status(409).json({ error: result.error, ...(result.preview ? { preview: result.preview } : {}) });
  }
  return onOk(result);
}

router.post('/:id/verification-runs/preview', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const result = await previewVerification(prisma, id, req.body);
    sendResult(res, result, ({ preview }) => res.json(preview));
  } catch (e) {
    next(e);
  }
});

router.post('/:id/verification-runs', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const result = await prisma.$transaction((tx) => createVerificationRun(tx, id, req.body), { timeout: 30_000 });
    sendResult(res, result, ({ run, preview }) =>
      res.status(201).json(serializeVerificationRun(run, { preview, progress: null }))
    );
  } catch (e) {
    next(e);
  }
});

router.get('/:id/verification-runs', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const exists = await prisma.securityAssessment.findUnique({ where: { id }, select: { id: true } });
    if (!exists) return res.status(404).json({ error: 'Assessment not found.' });
    const runs = await prisma.assessmentVerificationRun.findMany({
      where: { assessmentId: id },
      orderBy: { id: 'desc' },
    });
    const progress = await progressFor(runs.map((run) => run.id));
    res.json({
      items: runs.map((run) => serializeVerificationRun(run, { progress: progress.get(run.id.toString()) ?? null })),
    });
  } catch (e) {
    next(e);
  }
});

router.get('/:id/verification-runs/:runId', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const runId = routeId(req, res, 'runId');
    if (runId === null) return;
    const run = await prisma.assessmentVerificationRun.findFirst({ where: { id: runId, assessmentId: id } });
    if (!run) return res.status(404).json({ error: 'Verification run not found.' });
    const progress = await progressFor([run.id]);
    res.json(serializeVerificationRun(run, { progress: progress.get(run.id.toString()) ?? null }));
  } catch (e) {
    next(e);
  }
});

router.post('/:id/verification-runs/:runId/actions', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const runId = routeId(req, res, 'runId');
    if (runId === null) return;
    const result = await prisma.$transaction((tx) => applyRunAction(tx, id, runId, req.body), { timeout: 30_000 });
    sendResult(res, result, ({ run }) => res.json(serializeVerificationRun(run)));
  } catch (e) {
    next(e);
  }
});

router.get('/:id/verifications', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const where = parseVerificationQuery(id, req.query);
    const pagination = parsePagination(req.query);
    const exists = await prisma.securityAssessment.findUnique({ where: { id }, select: { id: true } });
    if (!exists) return res.status(404).json({ error: 'Assessment not found.' });
    const [totalItems, rows] = await Promise.all([
      prisma.assessmentFindingVerification.count({ where }),
      prisma.assessmentFindingVerification.findMany({
        where,
        orderBy: [{ runId: 'desc' }, { id: 'asc' }],
        skip: pagination.skip,
        take: pagination.pageSize,
        select: VERIFICATION_LIST_SELECT,
      }),
    ]);
    const findings = rows.length
      ? await prisma.assessmentFinding.findMany({
          where: { id: { in: [...new Set(rows.map((row) => row.findingId))] } },
          select: { id: true, finding: true, impactLevel: true, validationVerdict: true, rank: true },
        })
      : [];
    const byId = new Map(findings.map((finding) => [finding.id.toString(), finding]));
    res.json(
      pageEnvelope(
        rows.map((row) => serializeFindingVerification(row, { finding: byId.get(row.findingId.toString()) ?? null })),
        totalItems,
        pagination
      )
    );
  } catch (e) {
    next(e);
  }
});

router.get('/:id/verifications/:verificationId', async (req, res, next) => {
  try {
    const id = routeId(req, res);
    if (id === null) return;
    const verificationId = routeId(req, res, 'verificationId');
    if (verificationId === null) return;
    const row = await prisma.assessmentFindingVerification.findFirst({
      where: { id: verificationId, assessmentId: id },
    });
    if (!row) return res.status(404).json({ error: 'Verification not found.' });
    const finding = await prisma.assessmentFinding.findUnique({
      where: { id: row.findingId },
      select: { id: true, finding: true, impactLevel: true, validationVerdict: true, rank: true },
    });
    res.json(serializeFindingVerification(row, { detail: true, finding }));
  } catch (e) {
    next(e);
  }
});

export default router;
