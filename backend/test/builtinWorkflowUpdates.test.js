import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  applyBuiltinWorkflowUpdates,
  planBuiltinWorkflowUpdates,
  updatableSeeds,
} from '../src/lib/builtinWorkflowUpdates.js';
import { DEFAULT_WORKFLOWS, seedStepRows } from '../src/lib/defaultWorkflows.js';
import { describePlan, parseArgs } from '../scripts/update-builtin-workflows.js';

// In-memory workflows, steps and scans with the Prisma calls the module uses.
// Records every write so tests can prove existing rows are never changed.
function fakeDatabase() {
  let nextId = 100n;
  const workflows = [];
  const steps = new Map();
  const scans = [];
  const writes = [];
  const addSteps = (rows) =>
    rows.map((row) => {
      const id = nextId++;
      steps.set(String(id), { id, ...row });
      return id;
    });
  const addWorkflow = (name, rows) => {
    const workflow = { id: nextId++, name, stepIds: addSteps(rows), insertedAt: new Date(Number(nextId)) };
    workflows.push(workflow);
    return workflow;
  };
  const matches = (workflow, where) =>
    typeof where.name === 'object' ? workflow.name.startsWith(where.name.startsWith) : workflow.name === where.name;
  const tx = {
    workflow: {
      findFirst: async ({ where }) => workflows.find((workflow) => matches(workflow, where)) ?? null,
      findMany: async ({ where }) => workflows.filter((workflow) => matches(workflow, where)),
      create: async ({ data }) => {
        writes.push(['workflow.create', data.name]);
        const saved = { id: nextId++, insertedAt: new Date(), ...data };
        workflows.push(saved);
        return saved;
      },
      update: async () => {
        throw new Error('existing workflows must not be updated');
      },
      delete: async () => {
        throw new Error('existing workflows must not be deleted');
      },
    },
    step: {
      findMany: async ({ where }) => where.id.in.map((id) => steps.get(String(id))).filter(Boolean),
      create: async ({ data }) => {
        writes.push(['step.create', data.name]);
        const [id] = addSteps([data]);
        return steps.get(String(id));
      },
      deleteMany: async () => {
        throw new Error('steps must not be deleted');
      },
    },
    scan: {
      count: async ({ where }) => scans.filter((scan) => scan.workflowId === where.workflowId).length,
    },
  };
  return { tx, workflows, steps, scans, writes, addWorkflow };
}

const SEEDS = updatableSeeds();
const outdated = (seed) => seedStepRows(seed).map((row) => ({ ...row, content: `${row.content}\n(old prompt)` }));

test('only the nine security-coverage built-ins are updatable', () => {
  assert.equal(SEEDS.length, 9);
  assert.ok(SEEDS.every((seed) => seed.name.startsWith('security-coverage-')));
  assert.ok(DEFAULT_WORKFLOWS.some((seed) => seed.name === 'external-flow-analysis'));
  assert.ok(!SEEDS.some((seed) => seed.name === 'external-flow-analysis'));
});

test('outdated in-use built-ins are installed as new rows; nothing existing changes; re-running is a no-op', async () => {
  const db = fakeDatabase();
  const external = DEFAULT_WORKFLOWS.find((seed) => seed.name === 'external-flow-analysis');
  const externalRow = db.addWorkflow(external.name, outdated(external));
  const [first, second, ...rest] = SEEDS;
  const firstRow = db.addWorkflow(first.name, outdated(first));
  db.addWorkflow(second.name, seedStepRows(second));
  for (const seed of rest.slice(0, 3)) db.addWorkflow(seed.name, outdated(seed));
  db.scans.push({ id: 1n, workflowId: firstRow.id }, { id: 2n, workflowId: externalRow.id });
  const before = JSON.stringify([...db.workflows, ...db.steps.values()], (_, value) =>
    typeof value === 'bigint' ? value.toString() : value
  );

  const plan = await planBuiltinWorkflowUpdates(db.tx, { label: 'test' });
  assert.deepEqual(
    plan.map(({ name, action }) => [name, action]),
    [
      [first.name, 'install'],
      [second.name, 'up-to-date'],
      ...rest.slice(0, 3).map((seed) => [seed.name, 'install']),
      ...rest.slice(3).map((seed) => [seed.name, 'missing']),
    ]
  );
  assert.equal(plan[0].scanCount, 1);
  assert.equal(plan[0].installName, `${first.name} (test)`);
  assert.match(describePlan(plan)[0], /install updated copy .* used by 1 scan/);
  // Planning is read-only.
  assert.deepEqual(db.writes, []);

  const created = await applyBuiltinWorkflowUpdates(db.tx, plan);
  assert.deepEqual(
    created.map(({ name }) => name),
    [first, ...rest.slice(0, 3)].map((seed) => `${seed.name} (test)`)
  );
  const after = JSON.stringify(
    [
      ...db.workflows.filter((workflow) => !workflow.name.endsWith('(test)')),
      ...[...db.steps.values()].filter((step) => !created.some((workflow) => workflow.stepIds.includes(step.id))),
    ],
    (_, value) => (typeof value === 'bigint' ? value.toString() : value)
  );
  assert.equal(after, before, 'existing workflow and step rows are unchanged');
  assert.ok(db.writes.every(([kind]) => kind.endsWith('.create')));

  const again = await planBuiltinWorkflowUpdates(db.tx, { label: 'other' });
  assert.equal(again[0].action, 'already-installed');
  assert.deepEqual(await applyBuiltinWorkflowUpdates(db.tx, again), []);
});

test('the default label is derived from the seed content', async () => {
  const db = fakeDatabase();
  db.addWorkflow(SEEDS[0].name, outdated(SEEDS[0]));
  const [item] = await planBuiltinWorkflowUpdates(db.tx);
  assert.match(item.installName, new RegExp(`^${SEEDS[0].name} \\(updated [0-9a-f]{8}\\)$`));
});

test('the script defaults to a dry run and validates its arguments', () => {
  assert.deepEqual(parseArgs([]), { apply: false, label: null });
  assert.deepEqual(parseArgs(['--apply', '--label', 'v1.5']), { apply: true, label: 'v1.5' });
  assert.throws(() => parseArgs(['--label', 'x;drop']), /--label/);
  assert.throws(() => parseArgs(['--force']), /Unknown argument/);
});
