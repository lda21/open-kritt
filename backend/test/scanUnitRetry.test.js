import assert from 'node:assert/strict';
import test from 'node:test';

import { classifyGivenUpUnits, planUnitRetry } from '../src/lib/scanUnitRetry.js';
import { retryFailedUnits } from '../src/routes/scans.js';
import { ValidationError } from '../src/lib/validation.js';

const NOW = new Date('2026-12-09T10:00:00Z');

function unit(prevId, extra = {}) {
  return {
    stepId: '3',
    stepName: 'Investigate flow vulnerabilities',
    depth: 2,
    prevId: String(prevId),
    prevTable: 'workflows.step_results',
    repeatRun: 1,
    refused: false,
    cyberSafetyBlocked: false,
    attempts: 3,
    error: 'step failed after 3 attempts',
    ...extra,
  };
}

function scan(overrides = {}) {
  return {
    id: 52n,
    status: 'completed',
    jobLimit: 400,
    jobsStarted: 380,
    configuration: {},
    reasoning: { incomplete_units: [], continuations: [{ at: 'earlier' }] },
    ...overrides,
  };
}

test('refused units and units with a cyber-safety block are never retried', () => {
  const { retryable, refused, retryableBySteps } = classifyGivenUpUnits([
    unit(1),
    unit(2, { refused: true }),
    unit(3, { cyberSafetyBlocked: true }),
    unit(4),
  ]);
  assert.deepEqual(
    retryable.map((item) => item.prevId),
    ['1', '4']
  );
  assert.deepEqual(
    refused.map((item) => item.prevId),
    ['2', '3']
  );
  assert.deepEqual(retryableBySteps, [
    { stepId: '3', stepName: 'Investigate flow vulnerabilities', depth: 2, count: 2 },
  ]);
});

test('planUnitRetry returns the scan to pending, keeps histories and refuses what it cannot retry', () => {
  const plan = planUnitRetry({ scan: scan(), units: [unit(1), unit(2, { refused: true })], now: NOW });
  assert.equal(plan.kind, 'ok');
  assert.equal(plan.data.status, 'pending');
  assert.equal(plan.data.lastResumedAt, NOW);
  assert.equal('jobLimit' in plan.data, false);
  assert.deepEqual(plan.data.reasoning.continuations, [{ at: 'earlier' }]);
  assert.equal(plan.data.reasoning.unit_retries.length, 1);
  assert.equal(plan.entry.retried_units, 1);
  assert.equal(plan.entry.not_retried_refused_units, 1);
  assert.equal(plan.retryable.length, 1);

  const raised = planUnitRetry({ scan: scan(), units: [unit(1)], jobLimit: 900, now: NOW });
  assert.equal(raised.data.jobLimit, 900);
  assert.match(planUnitRetry({ scan: scan(), units: [unit(1)], jobLimit: 300 }).error, /cannot be below 380/);
  assert.match(planUnitRetry({ scan: scan({ status: 'running' }), units: [unit(1)] }).error, /running scan/);
  assert.match(planUnitRetry({ scan: scan(), units: [unit(1)], runningJobs: 1 }).error, /still writing/);
  assert.match(planUnitRetry({ scan: scan(), units: [] }).error, /no failed units/);
  assert.match(planUnitRetry({ scan: scan(), units: [unit(2, { refused: true })] }).error, /never retried/);
});

function retryTx(row, units, { running = 0 } = {}) {
  const writes = [];
  return {
    writes,
    $queryRaw: async (strings) => (strings.join('').includes('step_metadata m') ? units : []),
    $executeRaw: async () => {
      writes.push('supersede');
      return 1;
    },
    scan: {
      findUnique: async () => row,
      update: async ({ data }) => {
        writes.push(data);
        return { ...row, ...data };
      },
    },
    stepMetadata: { count: async () => running },
    postProcessMetadata: { count: async () => 0 },
  };
}

test('retryFailedUnits checks the access program before anything is written (fail closed)', async () => {
  const checked = [];
  const tx = retryTx(scan(), [unit(1), unit(2, { cyberSafetyBlocked: true })]);
  const result = await retryFailedUnits(tx, 52n, {}, { checkAccessProgram: async (_tx, row) => checked.push(row.id) });
  assert.equal(result.kind, 'ok');
  assert.deepEqual(checked, [52n]);
  // One unit superseded (the blocked one is not), then the scan update.
  assert.equal(tx.writes.filter((item) => item === 'supersede').length, 1);
  assert.equal(tx.writes.at(-1).status, 'pending');

  const refused = retryTx(scan(), [unit(1)]);
  await assert.rejects(
    retryFailedUnits(
      refused,
      52n,
      {},
      {
        checkAccessProgram: async () => {
          throw new ValidationError([{ field: 'codex_access_program', message: 'not available' }]);
        },
      }
    ),
    ValidationError
  );
  assert.deepEqual(refused.writes, []);

  assert.equal((await retryFailedUnits(retryTx(null, []), 52n, {})).kind, 'not-found');
  await assert.rejects(retryFailedUnits(retryTx(scan(), [unit(1)]), 52n, { jobLimit: null }), ValidationError);
});
