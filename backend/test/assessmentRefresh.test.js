import assert from 'node:assert/strict';
import test from 'node:test';

import {
  activeRefreshRound,
  planAssessmentRefresh,
  refreshAvailability,
  refreshRoundJobFilter,
  validateRefreshRequest,
} from '../src/lib/assessmentRefresh.js';
import { serializeAssessment } from '../src/lib/assessments.js';
import { ValidationError } from '../src/lib/validation.js';
import { assessmentRefreshAvailability, refreshAssessment } from '../src/routes/assessments.js';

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
