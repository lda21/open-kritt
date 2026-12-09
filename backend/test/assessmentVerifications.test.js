import assert from 'node:assert/strict';
import test from 'node:test';

import {
  DEFAULT_VERIFICATION_LEVELS,
  DEFAULT_VERIFICATION_VERDICTS,
  MAX_VERIFICATION_JOBS,
  orderTargets,
  parseVerificationQuery,
  planRunAction,
  runProgress,
  sameAsPrimary,
  serializeFindingVerification,
  targetWhere,
  validateVerificationRequest,
} from '../src/lib/assessmentVerifications.js';
import { ValidationError } from '../src/lib/validation.js';
import { applyRunAction, createVerificationRun, previewVerification } from '../src/routes/assessmentVerifications.js';

// -- a minimal in-memory Prisma for the tables these routes use --------------------------------

function matches(row, where) {
  for (const [key, condition] of Object.entries(where || {})) {
    if (key === 'AND') {
      if (!condition.every((item) => matches(row, item))) return false;
    } else if (key === 'OR') {
      if (!condition.some((item) => matches(row, item))) return false;
    } else if (key === 'NOT') {
      if (matches(row, condition)) return false;
    } else if (condition !== null && typeof condition === 'object' && !(typeof condition === 'bigint')) {
      const value = row[key];
      if ('in' in condition && !condition.in.includes(value)) return false;
      if ('lt' in condition && !(value !== null && value < condition.lt)) return false;
      if ('gt' in condition && !(value !== null && value > condition.gt)) return false;
      if ('contains' in condition && !(typeof value === 'string' && value.includes(condition.contains))) return false;
    } else if (row[key] !== condition) {
      return false;
    }
  }
  return true;
}

function table(rows) {
  let next = 1000n;
  return {
    rows,
    async findUnique({ where }) {
      return rows.find((row) => matches(row, where)) ?? null;
    },
    async findFirst({ where }) {
      return rows.find((row) => matches(row, where)) ?? null;
    },
    async findMany({ where, select }) {
      return rows
        .filter((row) => matches(row, where))
        .map((row) => (select ? Object.fromEntries(Object.keys(select).map((key) => [key, row[key]])) : { ...row }));
    },
    async create({ data }) {
      const row = { id: next++, createdAt: new Date(), ...data };
      rows.push(row);
      return { ...row };
    },
    async createMany({ data }) {
      for (const item of data)
        rows.push({ id: next++, status: 'pending', error: null, availableAt: new Date(), ...item });
      return { count: data.length };
    },
    async update({ where, data }) {
      const row = rows.find((item) => matches(item, where));
      Object.assign(row, data);
      return { ...row };
    },
    async updateMany({ where, data }) {
      const hit = rows.filter((row) => matches(row, where));
      for (const row of hit) Object.assign(row, data);
      return { count: hit.length };
    },
  };
}

const PRIMARY = { model: 'primary-model', modelProvider: 'codex', harness: 'codex', thinkingEffort: 'high' };

function finding(id, impactLevel, validationVerdict, overrides = {}) {
  return {
    id: BigInt(id),
    assessmentId: 8n,
    isCanonical: true,
    impactLevel,
    validationVerdict,
    cwe: 'CWE-89',
    rank: id,
    severity: { level: impactLevel },
    validation: { verdict: validationVerdict },
    ...overrides,
  };
}

function fakeDb({ status = 'completed', configuration = {} } = {}) {
  const findings = [
    finding(1, 'critical', 'confirmed'),
    finding(2, 'high', 'needs_human'),
    finding(3, 'high', 'false_positive'),
    finding(4, 'medium', 'confirmed'),
    finding(5, 'critical', 'confirmed', { isCanonical: false }),
    finding(6, 'high', 'inconclusive', { rank: 1 }),
    finding(7, null, 'confirmed'),
    finding(8, 'critical', 'needs_runtime', { isCanonical: null }),
  ];
  const db = {
    locks: [],
    securityAssessment: table([{ id: 8n, status, configuration, ...PRIMARY }]),
    assessmentFinding: table(findings),
    assessmentVerificationRun: table([]),
    assessmentFindingVerification: table([]),
    modelCatalog: table([]),
    async $queryRaw(strings, ...values) {
      db.locks.push(strings.join('?').trim().split(/\s+/).slice(0, 4).join(' '));
      return values;
    },
  };
  return db;
}

const SECOND = { modelProvider: 'claude', model: 'second-model', harness: 'claude-code', thinkingEffort: 'high' };
const allowAll = async () => {};

// -- request validation ------------------------------------------------------------------------

test('a request needs an explicit provider; there is no default provider', () => {
  assert.throws(
    () => validateVerificationRequest({ model: 'second-model', harness: 'codex' }),
    (error) => error instanceof ValidationError && error.errors.some((item) => item.field === 'modelProvider')
  );
  const request = validateVerificationRequest({ ...SECOND });
  assert.deepEqual(request.filter, {
    impactLevels: [...DEFAULT_VERIFICATION_LEVELS],
    verdicts: [...DEFAULT_VERIFICATION_VERDICTS],
  });
  assert.equal(request.maxJobs, 100);
  assert.equal(request.accessProgram, null);
  assert.equal(request.confirmCount, null);
});

test('filters, limits, access programs and unknown fields are validated', () => {
  const request = validateVerificationRequest({
    modelProvider: 'codex',
    model: 'second-model',
    harness: 'codex',
    accessProgram: 'daybreak_blue',
    impactLevels: ['HIGH', 'critical', 'high'],
    verdicts: ['confirmed'],
    maxJobs: 7,
    confirmCount: 3,
  });
  assert.deepEqual(request.filter, { impactLevels: ['critical', 'high'], verdicts: ['confirmed'] });
  assert.equal(request.accessProgram, 'daybreak_blue');
  assert.equal(request.maxJobs, 7);
  for (const body of [
    { ...SECOND, accessProgram: 'daybreak_blue' },
    { ...SECOND, accessProgram: 'made_up' },
    { ...SECOND, impactLevels: [] },
    { ...SECOND, verdicts: ['maybe'] },
    { ...SECOND, maxJobs: MAX_VERIFICATION_JOBS + 1 },
    { ...SECOND, maxJobs: 0 },
    { ...SECOND, surprise: true },
  ]) {
    assert.throws(() => validateVerificationRequest(body), ValidationError, JSON.stringify(body));
  }
  assert.throws(() => validateVerificationRequest({ ...SECOND }, { requireConfirmCount: true }), /Validation failed/);
});

test('the second model must differ from the assessment model', () => {
  const primary = { model: 'm', modelProvider: 'codex', accessProgram: 'daybreak_blue' };
  assert.equal(
    sameAsPrimary(primary, { selection: { model: 'm', modelProvider: 'codex' }, accessProgram: 'daybreak_blue' }),
    true
  );
  // Another access program alone is not an independent opinion; names are compared normalized.
  assert.equal(
    sameAsPrimary(primary, { selection: { model: 'm', modelProvider: 'codex' }, accessProgram: null }),
    true
  );
  assert.equal(
    sameAsPrimary(primary, { selection: { model: ' M ', modelProvider: 'Codex' }, accessProgram: 'daybreak_red' }),
    true
  );
  assert.equal(sameAsPrimary(primary, { selection: { model: 'm', modelProvider: 'claude' } }), false);
  assert.equal(
    sameAsPrimary(primary, { selection: { model: 'm2', modelProvider: 'codex' }, accessProgram: 'daybreak_blue' }),
    false
  );
});

test('targets: canonical findings at the levels and verdicts, in level then rank order', async () => {
  const db = fakeDb();
  const where = targetWhere(8n, { impactLevels: ['critical', 'high'], verdicts: [...DEFAULT_VERIFICATION_VERDICTS] });
  const rows = orderTargets(
    await db.assessmentFinding.findMany({ where, select: { id: true, impactLevel: true, rank: true } })
  );
  assert.deepEqual(
    rows.map((row) => row.id),
    [1n, 8n, 6n, 2n]
  );
  const unrated = await db.assessmentFinding.findMany({
    where: targetWhere(8n, { impactLevels: ['unrated'], verdicts: ['confirmed'] }),
  });
  assert.deepEqual(
    unrated.map((row) => row.id),
    [7n]
  );
});

// -- preview and create ------------------------------------------------------------------------

test('the preview shows how many findings a run will verify', async () => {
  const result = await previewVerification(fakeDb(), 8n, { ...SECOND });
  assert.equal(result.kind, 'ok');
  assert.equal(result.preview.matched, 4);
  assert.equal(result.preview.willVerify, 4);
  assert.deepEqual(result.preview.byLevel, { critical: 2, high: 2 });
  assert.deepEqual(result.preview.findingIds, ['1', '8', '6', '2']);
  assert.equal(result.preview.blocker, null);
  const capped = await previewVerification(fakeDb(), 8n, { ...SECOND, maxJobs: 3 });
  assert.equal(capped.preview.exceedsLimit, true);
  assert.equal(capped.preview.willVerify, 0);
  assert.match(capped.preview.blocker, /more than the run may verify/);
  assert.equal((await previewVerification(fakeDb(), 9n, { ...SECOND })).kind, 'not-found');
});

test('a run is created with its targets fixed and the primary findings untouched', async () => {
  const db = fakeDb();
  const before = structuredClone(db.assessmentFinding.rows);
  const result = await createVerificationRun(db, 8n, { ...SECOND, confirmCount: 4 }, { assertAvailable: allowAll });
  assert.equal(result.kind, 'ok');
  assert.equal(result.run.plannedCount, 4);
  assert.equal(result.run.modelProvider, 'claude');
  assert.deepEqual(result.run.filter, {
    impact_levels: ['critical', 'high'],
    verdicts: [...DEFAULT_VERIFICATION_VERDICTS],
  });
  const rows = db.assessmentFindingVerification.rows;
  assert.deepEqual(
    rows.map((row) => [row.findingId, row.originalVerdict, row.originalImpactLevel]),
    [
      [1n, 'confirmed', 'critical'],
      [8n, 'needs_runtime', 'critical'],
      [6n, 'inconclusive', 'high'],
      [2n, 'needs_human', 'high'],
    ]
  );
  assert.ok(
    rows.every((row) => row.provider === 'claude' && row.model === 'second-model' && row.accessProgram === null)
  );
  assert.deepEqual(db.assessmentFinding.rows, before);
  assert.match(db.locks[0], /SELECT id FROM public.security_assessments/);
});

test('create is refused for a changed count, too many findings, the same model or a running assessment', async () => {
  const cases = [
    [{ ...SECOND, confirmCount: 3 }, {}, /not the confirmed 3/],
    [{ ...SECOND, confirmCount: 4, maxJobs: 3 }, {}, /more than the run may verify/],
    [{ ...SECOND, impactLevels: ['low'], confirmCount: 0 }, {}, /No finding matches/],
    [{ ...PRIMARY, confirmCount: 4 }, {}, /differs from the assessment model/],
    [{ ...SECOND, confirmCount: 4 }, { status: 'running' }, /Only a completed assessment/],
  ];
  for (const [body, options, pattern] of cases) {
    const db = fakeDb(options);
    const result = await createVerificationRun(db, 8n, body, { assertAvailable: allowAll });
    assert.equal(result.kind, 'conflict', JSON.stringify(body));
    assert.match(result.error, pattern);
    assert.equal(db.assessmentVerificationRun.rows.length, 0);
    assert.equal(db.assessmentFindingVerification.rows.length, 0);
  }
});

test('the same model with a different access program is not a second model', async () => {
  const db = fakeDb({ configuration: { codex_access_program: 'daybreak_red' } });
  db.modelCatalog.rows.push({
    provider: 'codex',
    status: 'ready',
    defaultModel: 'primary-model',
    models: [{ id: 'primary-model', thinkingEfforts: ['high'], accessPrograms: ['daybreak_blue', 'daybreak_red'] }],
  });
  const checked = [];
  const result = await createVerificationRun(
    db,
    8n,
    { ...PRIMARY, accessProgram: 'daybreak_blue', confirmCount: 4 },
    { assertAvailable: async (selection) => checked.push(selection) }
  );
  assert.equal(result.kind, 'conflict');
  assert.match(result.error, /another access program is not enough/);
  assert.equal(checked.length, 0);
  assert.equal(db.assessmentVerificationRun.rows.length, 0);
});

test('the access program is checked against the catalog and fails closed', async () => {
  const db = fakeDb();
  db.modelCatalog.rows.push({
    provider: 'codex',
    status: 'ready',
    defaultModel: 'second-model',
    models: [{ id: 'second-model', thinkingEfforts: ['high'], accessPrograms: ['standard'] }],
  });
  await assert.rejects(
    createVerificationRun(
      db,
      8n,
      {
        modelProvider: 'codex',
        model: 'second-model',
        harness: 'codex',
        accessProgram: 'daybreak_blue',
        confirmCount: 4,
      },
      { assertAvailable: allowAll }
    ),
    (error) =>
      error instanceof ValidationError && /"daybreak_blue" is not available for model/.test(error.errors[0].message)
  );
  assert.equal(db.assessmentVerificationRun.rows.length, 0);
});

test('an unavailable model is refused before the run is stored', async () => {
  const db = fakeDb();
  const refuse = async () => {
    throw new ValidationError([{ field: 'model', message: 'Model is not available.' }]);
  };
  await assert.rejects(
    createVerificationRun(db, 8n, { ...SECOND, confirmCount: 4 }, { assertAvailable: refuse }),
    ValidationError
  );
  assert.equal(db.assessmentVerificationRun.rows.length, 0);
});

// -- run actions -------------------------------------------------------------------------------

test('stop and resume; resume resets failed jobs but never refused ones', async () => {
  const db = fakeDb();
  const { run } = await createVerificationRun(db, 8n, { ...SECOND, confirmCount: 4 }, { assertAvailable: allowAll });
  const [first, second, third] = db.assessmentFindingVerification.rows;
  Object.assign(first, { status: 'failed', error: 'attempt 1: timeout' });
  Object.assign(second, { status: 'refused', error: 'refused. Diagnostic: cyber_safety_blocked.' });
  Object.assign(third, { status: 'pending', availableAt: new Date(Date.now() + 3_600_000) });

  const stopped = await applyRunAction(db, 8n, run.id, { action: 'stop' }, { assertAvailable: allowAll });
  assert.equal(stopped.run.status, 'stopped');
  assert.equal(
    (await applyRunAction(db, 8n, run.id, { action: 'stop' }, { assertAvailable: allowAll })).kind,
    'conflict'
  );

  const checked = [];
  const resumed = await applyRunAction(
    db,
    8n,
    run.id,
    { action: 'resume' },
    {
      assertAvailable: async (selection) => checked.push(selection),
    }
  );
  assert.equal(resumed.run.status, 'pending');
  assert.equal(first.status, 'pending');
  assert.equal(second.status, 'refused');
  assert.ok(third.availableAt <= new Date());
  assert.deepEqual(checked[0], {
    model: 'second-model',
    modelProvider: 'claude',
    harness: 'claude-code',
    thinkingEffort: 'high',
  });
  assert.equal((await applyRunAction(db, 8n, 999n, { action: 'stop' })).kind, 'not-found');
  assert.equal(planRunAction({ status: 'completed' }, 'resume').kind, 'conflict');
  await assert.rejects(applyRunAction(db, 8n, run.id, { action: 'delete' }), ValidationError);
});

// -- serialization and queries -------------------------------------------------------------------

test('results serialize with an agreement flag and no prompt in lists', () => {
  const item = serializeFindingVerification(
    {
      id: 3n,
      runId: 2n,
      assessmentId: 8n,
      findingId: 1n,
      provider: 'claude',
      model: 'second-model',
      originalVerdict: 'confirmed',
      status: 'completed',
      verdict: 'false_positive',
      agreement: 'disagree',
      validation: { verdict_reason: 'not_reachable', cwe: 'CWE-89' },
      promptFilled: 'prompt',
      runTimeMs: 12n,
    },
    {
      finding: {
        finding: { title: 'SQL injection' },
        impactLevel: 'critical',
        validationVerdict: 'confirmed',
        rank: 1,
      },
    }
  );
  assert.equal(item.majorDisagreement, true);
  assert.equal(item.runTimeMs, 12);
  assert.equal(item.finding.title, 'SQL injection');
  assert.equal('promptFilled' in item, false);
  assert.deepEqual(
    runProgress([
      { status: 'completed', agreement: 'agree', _count: { _all: 2 } },
      { status: 'completed', agreement: 'disagree', _count: { _all: 1 } },
      { status: 'pending', agreement: null, _count: { _all: 3 } },
    ]).byAgreement,
    { agree: 2, disagree: 1, inconclusive: 0 }
  );
  assert.deepEqual(parseVerificationQuery(8n, { agreement: 'disagree', runId: '4' }), {
    assessmentId: 8n,
    agreement: 'disagree',
    runId: 4n,
  });
  assert.throws(() => parseVerificationQuery(8n, { agreement: 'maybe' }), ValidationError);
});

test('results carry the second impact level and can be filtered by level agreement', () => {
  const item = serializeFindingVerification({
    id: 3n,
    runId: 2n,
    assessmentId: 8n,
    findingId: 1n,
    status: 'completed',
    originalImpactLevel: 'medium',
    secondImpactLevel: 'critical',
    levelAgreement: 'higher',
    levelDelta: 2,
    levelRationale: 'Unauthenticated.',
    levelIssue: null,
  });
  assert.deepEqual(
    [item.secondImpactLevel, item.levelAgreement, item.levelDelta, item.levelRationale, item.levelIssue],
    ['critical', 'higher', 2, 'Unauthenticated.', null]
  );
  assert.deepEqual(parseVerificationQuery(8n, { levelAgreement: 'lower' }), {
    assessmentId: 8n,
    levelAgreement: 'lower',
  });
  assert.deepEqual(parseVerificationQuery(8n, { levelAgreement: 'differs' }).levelAgreement, {
    in: ['higher', 'lower'],
  });
  assert.equal(parseVerificationQuery(8n, { levelAgreement: 'n/a' }).levelAgreement, 'n/a');
  assert.throws(() => parseVerificationQuery(8n, { levelAgreement: 'bigger' }), ValidationError);
});

test('run progress counts level agreement and the original x second level matrix', () => {
  const group = (status, levelAgreement, originalImpactLevel, secondImpactLevel, n) => ({
    status,
    agreement: 'agree',
    levelAgreement,
    originalImpactLevel,
    secondImpactLevel,
    _count: { _all: n },
  });
  const progress = runProgress([
    group('completed', 'same', 'critical', 'critical', 2),
    group('completed', 'lower', 'critical', 'high', 1),
    group('completed', 'higher', 'medium', 'critical', 1),
    group('completed', 'n/a', 'high', null, 3),
    group('completed', 'n/a', null, 'low', 1),
    group('pending', null, 'high', null, 4),
  ]);
  assert.deepEqual(progress.byLevelAgreement, { same: 2, higher: 1, lower: 1, 'n/a': 4 });
  assert.deepEqual(progress.levelMatrix, {
    critical: { critical: 2, high: 1 },
    medium: { critical: 1 },
    high: { none: 3 },
    unrated: { low: 1 },
  });
  assert.equal(progress.open, 4);
});

test('a run may verify up to 3000 findings, still with a confirmed count', () => {
  assert.equal(MAX_VERIFICATION_JOBS, 3000);
  const request = validateVerificationRequest(
    { ...SECOND, maxJobs: 3000, confirmCount: 2200 },
    { requireConfirmCount: true }
  );
  assert.equal(request.maxJobs, 3000);
  assert.equal(request.confirmCount, 2200);
  assert.throws(() => validateVerificationRequest({ ...SECOND, maxJobs: 3001 }), ValidationError);
  assert.throws(
    () => validateVerificationRequest({ ...SECOND, maxJobs: 3000 }, { requireConfirmCount: true }),
    ValidationError
  );
});
