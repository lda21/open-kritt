import assert from 'node:assert/strict';
import test from 'node:test';

import { estimateContinuationJobs, jobLimitOutcome, planScanContinuation } from '../src/lib/scanContinuation.js';
import { serializeScan } from '../src/lib/serialize.js';
import { continuationRequest, continueScan } from '../src/routes/scans.js';
import { ValidationError } from '../src/lib/validation.js';

const NOW = new Date('2026-12-08T10:00:00Z');

function unit(stepName, prevId, extra = {}) {
  return {
    unit_id: `${stepName}#${prevId}`,
    scope: 'flow',
    workflow: 'external-flow-analysis',
    status: 'not_started',
    reason: "Not started: the scan's job limit of 400 analysis jobs was reached.",
    attempts: 0,
    ...extra,
  };
}

// The shape of a scan that finished `completed` at its limit (job_limit_action "complete"),
// as engines before step_id/depth were recorded on units wrote it.
function limitedScan(overrides = {}) {
  return {
    id: 52n,
    status: 'completed',
    jobLimit: 400,
    jobsStarted: 400,
    reasoning: {
      code: 'job_limit_reached',
      limit: 400,
      used: 400,
      analysis_complete: false,
      incomplete_units: [
        ...Array.from({ length: 70 }, (_, index) => unit('Trace reachable flows', 1000 + index)),
        ...Array.from({ length: 4 }, (_, index) => unit('Investigate flow vulnerabilities', 2000 + index)),
        { unit_id: 'x', scope: 'y', status: 'refused', reason: 'blocked', attempts: 1 },
      ],
    },
    ...overrides,
  };
}

const STEPS = [
  { id: '1', name: 'Map external entrypoints', depth: 0, consumeAll: false },
  { id: '2', name: 'Trace reachable flows', depth: 1, consumeAll: false },
  { id: '3', name: 'Investigate flow vulnerabilities', depth: 2, consumeAll: false },
];

test('jobLimitOutcome counts the units the limit left unstarted, per step', () => {
  const outcome = jobLimitOutcome(limitedScan());
  assert.equal(outcome.reached, true);
  assert.equal(outcome.limit, 400);
  assert.equal(outcome.notStarted, 74);
  assert.equal(outcome.continuable, true);
  assert.deepEqual(
    outcome.notStartedBySteps.map((item) => [item.stepName, item.count]),
    [
      ['Trace reachable flows', 70],
      ['Investigate flow vulnerabilities', 4],
    ]
  );
  assert.equal(jobLimitOutcome({ status: 'completed', reasoning: { analysis_complete: true } }), null);
  assert.equal(jobLimitOutcome(limitedScan({ status: 'running' })).continuable, false);
});

test('serializeScan exposes the job limit outcome', () => {
  const scan = serializeScan({
    ...limitedScan(),
    workflowId: 1n,
    postScriptId: 1n,
    repoFull: 'org/app',
    commitSha: 'a'.repeat(40),
    insertedAt: NOW,
    updatedAt: NOW,
    configuration: {},
  });
  assert.equal(scan.jobLimitOutcome.notStarted, 74);
});

test('the continuation estimate follows the fan-out the scan observed', () => {
  // 30 traces produced 360 flows (12 per trace); investigations produce findings, not jobs.
  const estimate = estimateContinuationJobs({
    steps: STEPS,
    stepStats: {
      1: { completedJobs: 1, results: 100 },
      2: { completedJobs: 30, results: 360 },
      3: { completedJobs: 365, results: 0 },
    },
    notStartedBySteps: jobLimitOutcome(limitedScan()).notStartedBySteps,
  });
  // 70 traces x (1 + 12 investigations) + 4 investigations.
  assert.equal(estimate.estimatedJobs, 70 * 13 + 4);
  assert.equal(estimate.lowerBound, 74);
  assert.equal(estimate.unknown, false);

  const unknown = estimateContinuationJobs({
    steps: STEPS,
    stepStats: {},
    notStartedBySteps: [{ stepId: '2', count: 3 }],
  });
  assert.equal(unknown.unknown, true);
  assert.equal(unknown.estimatedJobs, 3);
});

test('planScanContinuation raises the limit, keeps history and refuses what it cannot continue', () => {
  const plan = planScanContinuation({ scan: limitedScan(), jobLimit: 1400, now: NOW });
  assert.equal(plan.kind, 'ok');
  assert.equal(plan.data.status, 'pending');
  assert.equal(plan.data.jobLimit, 1400);
  assert.deepEqual(Object.keys(plan.data.reasoning), ['continuations']);
  const [entry] = plan.data.reasoning.continuations;
  assert.equal(entry.previous_limit, 400);
  assert.equal(entry.not_started_units, 74);
  assert.equal(entry.previous_status, 'completed');

  const again = planScanContinuation({
    scan: limitedScan({ reasoning: { ...limitedScan().reasoning, continuations: [entry] } }),
    jobLimit: 1500,
    now: NOW,
  });
  assert.equal(again.data.reasoning.continuations.length, 2);
  // The retry-failed-units history is kept too.
  const retries = [{ at: '2026-12-01T00:00:00Z', retried_units: 3 }];
  const withRetries = planScanContinuation({
    scan: limitedScan({ reasoning: { ...limitedScan().reasoning, unit_retries: retries } }),
    jobLimit: 1500,
    now: NOW,
  });
  assert.deepEqual(withRetries.data.reasoning.unit_retries, retries);

  assert.match(planScanContinuation({ scan: limitedScan(), jobLimit: 400 }).error, /above the 400 jobs/);
  assert.match(planScanContinuation({ scan: limitedScan(), jobLimit: 500, runningJobs: 1 }).error, /still writing/);
  assert.match(planScanContinuation({ scan: limitedScan({ status: 'running' }), jobLimit: 500 }).error, /running scan/);
  assert.match(
    planScanContinuation({ scan: { status: 'completed', reasoning: {} }, jobLimit: 500 }).error,
    /not cut by its job limit/
  );
});

function continueTx(scan, { running = 0 } = {}) {
  const updates = [];
  return {
    updates,
    $queryRaw: async () => [],
    scan: {
      findUnique: async () => scan,
      update: async ({ data }) => {
        updates.push(data);
        return { ...scan, ...data };
      },
    },
    stepMetadata: { count: async () => running },
    postProcessMetadata: { count: async () => 0 },
  };
}

test('continueScan updates the scan in one locked transaction and checks the access program', async () => {
  const checked = [];
  const tx = continueTx(limitedScan());
  const result = await continueScan(
    tx,
    52n,
    { jobLimit: 1400 },
    { checkAccessProgram: async (_tx, scan) => checked.push(scan.id) }
  );
  assert.equal(result.kind, 'ok');
  assert.deepEqual(checked, [52n]);
  assert.equal(tx.updates[0].status, 'pending');

  // A program the catalog no longer lists fails closed and nothing is written.
  const refused = continueTx(limitedScan());
  await assert.rejects(
    continueScan(
      refused,
      52n,
      { jobLimit: 1400 },
      {
        checkAccessProgram: async () => {
          throw new ValidationError([{ field: 'codex_access_program', message: 'not available' }]);
        },
      }
    ),
    ValidationError
  );
  assert.equal(refused.updates.length, 0);

  await assert.rejects(continueScan(continueTx(limitedScan()), 52n, {}), ValidationError);
  await assert.rejects(continueScan(continueTx(limitedScan()), 52n, { jobLimit: null }), ValidationError);
  assert.equal((await continueScan(continueTx(null), 52n, { jobLimit: 5 })).kind, 'not-found');
  const busy = await continueScan(continueTx(limitedScan(), { running: 2 }), 52n, { jobLimit: 1400 });
  assert.equal(busy.kind, 'conflict');
});

test('the continuation estimate says plainly whether the remaining work is known', () => {
  const stats = {
    1: { completedJobs: 1, results: 100 },
    2: { completedJobs: 30, results: 360 },
    3: { completedJobs: 365, results: 0 },
  };
  // Traces left unstarted lead to investigations discovered only as they run.
  const estimated = estimateContinuationJobs({
    steps: STEPS,
    stepStats: stats,
    notStartedBySteps: jobLimitOutcome(limitedScan()).notStartedBySteps,
  });
  assert.equal(estimated.remainingWork, 'estimated');
  assert.match(estimated.note, /not known in advance/);
  assert.match(estimated.note, /run to completion with a hard cap/);

  // Investigations at the last depth lead to nothing further: the work is known.
  const known = estimateContinuationJobs({
    steps: STEPS,
    stepStats: stats,
    notStartedBySteps: [{ stepId: '3', count: 4 }],
  });
  assert.equal(known.remainingWork, 'known');
  assert.equal(known.estimatedJobs, 4);

  // No step at this depth produced results yet: the fan-out cannot be estimated.
  const unknown = estimateContinuationJobs({
    steps: STEPS,
    stepStats: {},
    notStartedBySteps: [{ stepId: '2', count: 3 }],
  });
  assert.equal(unknown.remainingWork, 'unknown');
  assert.match(unknown.note, /^Remaining work is unknown: at least 3 jobs/);
});

test('continuationRequest takes a job limit or a hard cap to run to completion', () => {
  assert.deepEqual(continuationRequest({ jobLimit: 900 }), { jobLimit: 900, mode: 'job_limit' });
  assert.deepEqual(continuationRequest({ runToCompletion: true, maxJobs: 5000 }), {
    jobLimit: 5000,
    mode: 'run_to_completion',
  });
  assert.deepEqual(continuationRequest({ run_to_completion: true, max_jobs: '5000' }), {
    jobLimit: 5000,
    mode: 'run_to_completion',
  });
  assert.deepEqual(continuationRequest({ runToCompletion: false, jobLimit: 900 }), {
    jobLimit: 900,
    mode: 'job_limit',
  });
  // A run to completion always has a hard cap, and only one of the two is given.
  assert.throws(() => continuationRequest({ runToCompletion: true }), ValidationError);
  assert.throws(() => continuationRequest({ runToCompletion: true, maxJobs: null }), ValidationError);
  assert.throws(() => continuationRequest({ runToCompletion: true, maxJobs: 0 }), ValidationError);
  assert.throws(() => continuationRequest({ runToCompletion: true, maxJobs: 5000, jobLimit: 900 }), ValidationError);
  assert.throws(() => continuationRequest({ runToCompletion: 'yes', maxJobs: 5000 }), ValidationError);
  assert.throws(() => continuationRequest({}), ValidationError);
});

test('continueScan runs to completion under the cap and still checks the access program', async () => {
  const checked = [];
  const tx = continueTx(limitedScan());
  const result = await continueScan(
    tx,
    52n,
    { runToCompletion: true, maxJobs: 5000 },
    { checkAccessProgram: async (_tx, scan) => checked.push(scan.id) }
  );
  assert.equal(result.kind, 'ok');
  assert.deepEqual(checked, [52n]);
  assert.equal(tx.updates[0].jobLimit, 5000);
  assert.equal(tx.updates[0].status, 'pending');
  assert.deepEqual(
    [result.continuation.mode, result.continuation.max_jobs, result.continuation.new_limit],
    ['run_to_completion', 5000, 5000]
  );

  const low = await continueScan(continueTx(limitedScan()), 52n, { runToCompletion: true, maxJobs: 400 });
  assert.equal(low.kind, 'conflict');
  assert.match(low.error, /cap counts the 400 jobs already started/);

  const refused = continueTx(limitedScan());
  await assert.rejects(
    continueScan(
      refused,
      52n,
      { runToCompletion: true, maxJobs: 5000 },
      {
        checkAccessProgram: async () => {
          throw new ValidationError([{ field: 'codex_access_program', message: 'not available' }]);
        },
      }
    ),
    ValidationError
  );
  assert.equal(refused.updates.length, 0);
});
