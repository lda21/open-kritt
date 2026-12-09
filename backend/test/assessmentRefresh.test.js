import assert from 'node:assert/strict';
import test from 'node:test';

import {
  activeRefreshRound,
  planAssessmentRefresh,
  planIntegrityAcknowledgement,
  refreshAvailability,
  refreshRoundJobFilter,
  validateIntegrityAcknowledgement,
  validateRefreshRequest,
} from '../src/lib/assessmentRefresh.js';
import { serializeAssessment } from '../src/lib/assessments.js';
import { ValidationError } from '../src/lib/validation.js';
import {
  acknowledgeRefreshIntegrity,
  assessmentRefreshAvailability,
  refreshAssessment,
} from '../src/routes/assessments.js';

const NOW = new Date('2026-12-08T10:00:00Z');

function completed(overrides = {}) {
  return {
    id: 8n,
    status: 'completed',
    stage: 'completed',
    scanIds: [43n, 52n],
    configuration: { job_limit: 3000, stages: {} },
    model: 'gpt-x',
    modelProvider: 'codex',
    harness: 'codex',
    thinkingEffort: 'high',
    ...overrides,
  };
}

const SCANS = [
  { id: 43n, status: 'completed' },
  { id: 52n, status: 'completed' },
];

test('refreshAvailability needs a completed assessment, completed member scans and new findings', () => {
  assert.deepEqual(refreshAvailability({ assessment: completed(), memberScans: SCANS, newFindings: 12 }), {
    available: true,
    newFindings: 12,
    reason: null,
  });
  assert.match(refreshAvailability({ assessment: completed({ status: 'running' }) }).reason, /completed assessment/);
  assert.match(
    refreshAvailability({ assessment: completed(), memberScans: [SCANS[0]], newFindings: 3 }).reason,
    /#52 no longer exist/
  );
  assert.match(
    refreshAvailability({
      assessment: completed(),
      memberScans: [SCANS[0], { id: 52n, status: 'post_processing' }],
      newFindings: 3,
    }).reason,
    /#52 \(post_processing\) are not completed/
  );
  assert.match(
    refreshAvailability({ assessment: completed(), memberScans: SCANS, newFindings: 3, undecided: 2 }).reason,
    /still being de-duplicated/
  );
  assert.match(refreshAvailability({ assessment: completed(), memberScans: SCANS }).reason, /no findings/);
});

test('planAssessmentRefresh appends a round, raises the limit and restarts at collect', () => {
  const availability = { available: true, newFindings: 40, reason: null };
  const plan = planAssessmentRefresh({
    assessment: completed(),
    availability,
    jobLimit: 3600,
    modelJobs: 2800,
    now: NOW,
  });
  assert.equal(plan.kind, 'ok');
  assert.equal(plan.data.status, 'pending');
  assert.equal(plan.data.stage, 'collect');
  assert.equal(plan.data.configuration.job_limit, 3600);
  assert.deepEqual(plan.data.configuration.refreshes, [
    {
      round: 1,
      state: 'requested',
      requested_at: NOW.toISOString(),
      new_findings_at_request: 40,
      model_jobs_before: 2800,
      job_limit_before: 3000,
      job_limit: 3600,
    },
  ]);
  const second = planAssessmentRefresh({
    assessment: completed({ configuration: plan.data.configuration }),
    availability,
    modelJobs: 2900,
    now: NOW,
  });
  assert.equal(second.data.configuration.refreshes[1].round, 2);
  assert.equal(
    serializeAssessment(completed({ configuration: second.data.configuration })).configuration.refreshes.length,
    2
  );

  assert.match(planAssessmentRefresh({ assessment: completed(), availability, modelJobs: 3000 }).error, /above 3000/);
  assert.equal(
    planAssessmentRefresh({ assessment: completed(), availability: { available: false, reason: 'no' } }).kind,
    'conflict'
  );
  assert.deepEqual(validateRefreshRequest({}), { jobLimit: null });
  assert.deepEqual(validateRefreshRequest({ jobLimit: '3500' }), { jobLimit: 3500 });
  assert.throws(() => validateRefreshRequest({ jobLimit: 5001 }), ValidationError);
  assert.throws(() => validateRefreshRequest({ status: 'pending' }), ValidationError);
});

function refreshTx(assessment, { modelJobs = 2800, catalog = null } = {}) {
  const updates = [];
  return {
    updates,
    $queryRaw: async () => [],
    assessmentJob: { count: async () => modelJobs },
    modelCatalog: { findUnique: async () => catalog },
    securityAssessment: {
      findUnique: async () => assessment,
      update: async ({ data }) => {
        updates.push(data);
        return { ...assessment, ...data };
      },
    },
  };
}

const AVAILABLE = async () => ({ available: true, newFindings: 40, reason: null });

test('refreshAssessment rechecks the model and keeps access-program selection fail-closed', async () => {
  const tx = refreshTx(completed());
  const result = await refreshAssessment(
    tx,
    8n,
    { jobLimit: 3600 },
    { assertAvailable: async () => {}, availability: AVAILABLE }
  );
  assert.equal(result.kind, 'ok');
  assert.equal(tx.updates[0].configuration.refreshes[0].round, 1);

  // A stored Codex access program the catalog does not list (the catalog is not even ready): refused.
  const withProgram = refreshTx(completed({ configuration: { job_limit: 3000, codex_access_program: 'trusted' } }));
  await assert.rejects(
    refreshAssessment(
      withProgram,
      8n,
      { jobLimit: 3600 },
      { assertAvailable: async () => {}, availability: AVAILABLE }
    ),
    ValidationError
  );
  assert.equal(withProgram.updates.length, 0);

  const unavailable = refreshTx(completed());
  await assert.rejects(
    refreshAssessment(
      unavailable,
      8n,
      { jobLimit: 3600 },
      {
        assertAvailable: async () => {
          throw new ValidationError([{ field: 'model', message: 'not available' }]);
        },
        availability: AVAILABLE,
      }
    ),
    ValidationError
  );
  assert.equal(unavailable.updates.length, 0);
  assert.equal((await refreshAssessment(refreshTx(null), 8n, {}, { availability: AVAILABLE })).kind, 'not-found');
});

test('availability reports the new findings and the model jobs a refresh limit must exceed', async () => {
  const db = {
    scan: { findMany: async () => SCANS },
    $queryRaw: async () => [{ new_findings: 37, undecided: 0 }],
    assessmentJob: {
      count: async ({ where }) => {
        assert.deepEqual(where, { assessmentId: 8n, kind: 'model' });
        return 2400;
      },
    },
  };
  assert.deepEqual(await assessmentRefreshAvailability(db, completed()), {
    available: true,
    newFindings: 37,
    reason: null,
    modelJobs: 2400,
  });
  const running = await assessmentRefreshAvailability(db, completed({ status: 'running' }));
  assert.equal(running.available, false);
});

test('activeRefreshRound names the requested last round only', () => {
  assert.equal(activeRefreshRound(null), null);
  assert.equal(activeRefreshRound({ refreshes: [] }), null);
  assert.equal(activeRefreshRound({ refreshes: [{ round: 1, state: 'completed' }] }), null);
  assert.equal(
    activeRefreshRound({
      refreshes: [
        { round: 1, state: 'completed' },
        { round: 2, state: 'requested' },
      ],
    }),
    2
  );
  assert.deepEqual(refreshRoundJobFilter({ refreshes: [{ round: 3, state: 'requested' }] }), {
    target: { path: ['refresh'], equals: 3 },
  });
  assert.deepEqual(refreshRoundJobFilter({}), {});
});

const FAILED_INTEGRITY = {
  checked: true,
  passed: false,
  checked_at: '2026-12-08T09:00:00Z',
  violations: 3,
  lost_rank: 2,
  changed_verdict: 1,
  findings_before: 70,
};

function integrityFailed(overrides = {}) {
  return completed({
    status: 'failed',
    stage: 'report',
    error: 'refresh 2 integrity check failed: ...',
    configuration: {
      job_limit: 3000,
      refreshes: [
        { round: 1, state: 'completed', integrity: { checked: true, passed: true } },
        { round: 2, state: 'requested', integrity: FAILED_INTEGRITY },
      ],
    },
    ...overrides,
  });
}

const ACK = {
  reason: 'Findings 12 and 13 were re-validated by mistake; accepted after review.',
  acknowledgedBy: 'ops-lead',
};

test('validateIntegrityAcknowledgement requires a typed reason and who acknowledges', () => {
  assert.deepEqual(validateIntegrityAcknowledgement({ ...ACK, reason: `  ${ACK.reason}  ` }), ACK);
  assert.throws(() => validateIntegrityAcknowledgement({}), ValidationError);
  assert.throws(() => validateIntegrityAcknowledgement({ ...ACK, reason: 'ok' }), ValidationError);
  assert.throws(() => validateIntegrityAcknowledgement({ ...ACK, acknowledgedBy: '  ' }), ValidationError);
  assert.throws(() => validateIntegrityAcknowledgement({ ...ACK, force: true }), ValidationError);
});

test('planIntegrityAcknowledgement records who, when, why and the counts on the active round', () => {
  const plan = planIntegrityAcknowledgement({
    assessment: integrityFailed(),
    request: ACK,
    requestId: 'req-1',
    now: NOW,
  });
  assert.equal(plan.kind, 'ok');
  assert.equal(plan.round, 2);
  assert.equal(plan.data.status, 'pending');
  assert.equal(plan.data.error, null);
  const [first, second] = plan.data.configuration.refreshes;
  assert.deepEqual(first, { round: 1, state: 'completed', integrity: { checked: true, passed: true } });
  assert.equal(second.state, 'requested');
  assert.equal(second.integrity.passed, false, 'the check result itself is kept');
  assert.deepEqual(second.integrity.overridden, {
    by: 'ops-lead',
    at: NOW.toISOString(),
    reason: ACK.reason,
    request_id: 'req-1',
    checked_at: '2026-12-08T09:00:00Z',
    counts: {
      violations: 3,
      disappeared: 0,
      lost_rank: 2,
      lost_severity: 0,
      lost_impact_level: 0,
      changed_severity: 0,
      changed_impact_level: 0,
      changed_verdict: 1,
      changed_canonical: 0,
    },
  });
  assert.deepEqual(second.integrity.overrides, [second.integrity.overridden]);

  for (const assessment of [
    integrityFailed({ status: 'running' }),
    integrityFailed({ stage: 'validation' }),
    completed(),
    integrityFailed({
      configuration: { refreshes: [{ round: 1, state: 'requested', integrity: { checked: true, passed: true } }] },
    }),
    integrityFailed({ configuration: { refreshes: [{ round: 1, state: 'requested' }] } }),
  ]) {
    assert.equal(planIntegrityAcknowledgement({ assessment, request: ACK, now: NOW }).kind, 'conflict');
  }
});

test('acknowledgeRefreshIntegrity requeues only the round report job and resumes the assessment', async () => {
  const requeued = [];
  const tx = refreshTx(integrityFailed());
  tx.assessmentJob.updateMany = async (args) => {
    requeued.push(args);
    return { count: 1 };
  };
  const result = await acknowledgeRefreshIntegrity(tx, 8n, ACK, { requestId: 'req-9', now: NOW });
  assert.equal(result.kind, 'ok');
  assert.equal(result.assessment.status, 'pending');
  assert.equal(tx.updates[0].configuration.refreshes[1].integrity.overridden.request_id, 'req-9');
  assert.deepEqual(requeued[0].where, {
    assessmentId: 8n,
    stage: 'report',
    status: 'failed',
    kind: { not: 'plan' },
    target: { path: ['refresh'], equals: 2 },
  });

  const refused = refreshTx(integrityFailed({ status: 'completed' }));
  refused.assessmentJob.updateMany = async () => assert.fail('nothing is requeued on a conflict');
  assert.equal((await acknowledgeRefreshIntegrity(refused, 8n, ACK)).kind, 'conflict');
  assert.equal(refused.updates.length, 0);
  await assert.rejects(acknowledgeRefreshIntegrity(refreshTx(integrityFailed()), 8n, {}), ValidationError);
});
