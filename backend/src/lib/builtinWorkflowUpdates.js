// Install updated built-in security-coverage workflows on an existing database
// without changing anything existing scans depend on.
//
// Built-in workflows are seeded only when missing (ensureDefaultWorkflows), so a
// deployment keeps the prompts it was first installed with. Scans reference their
// workflow row (scans.workflow_id) and, through step_metadata, step_results and
// step-id keyed scan settings (model overrides, skipped or shuffled steps), the
// workflow's step rows. The engine also reloads the workflow's current step_ids
// whenever a scan is resumed or re-run. Changing a workflow row or its steps in
// place would therefore change what an existing scan resumes with and orphan its
// recorded step ids.
//
// The safe method used here never updates or deletes an existing workflow or
// step row:
// - an up-to-date workflow is left alone;
// - an outdated workflow is installed as a NEW workflow row with new step rows,
//   named "<name> (<label>)", unless a row with that name prefix already has
//   exactly the seed's steps (so running it again changes nothing).
// Only the security-coverage-* built-ins are considered; external-flow-analysis
// and every other workflow are never touched.

import crypto from 'node:crypto';

import { createSeedSteps, DEFAULT_WORKFLOWS, seedStepRows } from './defaultWorkflows.js';

export const UPDATABLE_WORKFLOW_PREFIX = 'security-coverage-';

const STEP_FIELDS = [
  'content',
  'outputFormat',
  'name',
  'depth',
  'multiOutput',
  'consumesAll',
  'isLastStep',
  'outputTable',
];

function comparableSteps(rows) {
  return rows.map((row) => STEP_FIELDS.map((field) => row[field] ?? null));
}

export function seedDigest(workflow) {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify(comparableSteps(seedStepRows(workflow))))
    .digest('hex');
}

export function updatableSeeds(seeds = DEFAULT_WORKFLOWS) {
  return seeds.filter((workflow) => workflow.name.startsWith(UPDATABLE_WORKFLOW_PREFIX));
}

async function loadSteps(tx, stepIds) {
  if (!stepIds?.length) return null;
  const rows = await tx.step.findMany({ where: { id: { in: stepIds } } });
  const byId = new Map(rows.map((row) => [String(row.id), row]));
  const ordered = stepIds.map((id) => byId.get(String(id)));
  return ordered.every(Boolean) ? ordered : null;
}

function sameSteps(rows, seed) {
  return rows !== null && JSON.stringify(comparableSteps(rows)) === JSON.stringify(comparableSteps(seedStepRows(seed)));
}

/**
 * Decide, per updatable built-in, what to do. Read-only.
 * Returns [{name, action, workflowId?, scanCount?, installName?, existingId?}] where action is
 * 'missing' (not installed; normal startup seeding installs it), 'up-to-date',
 * 'already-installed' (an updated copy exists) or 'install' (create installName).
 */
export async function planBuiltinWorkflowUpdates(tx, { label, seeds = DEFAULT_WORKFLOWS } = {}) {
  const plan = [];
  for (const seed of updatableSeeds(seeds)) {
    const current = await tx.workflow.findFirst({
      where: { name: seed.name },
      orderBy: { insertedAt: 'asc' },
      select: { id: true, name: true, stepIds: true },
    });
    if (!current) {
      plan.push({ name: seed.name, action: 'missing' });
      continue;
    }
    const scanCount = await tx.scan.count({ where: { workflowId: current.id } });
    if (sameSteps(await loadSteps(tx, current.stepIds), seed)) {
      plan.push({ name: seed.name, action: 'up-to-date', workflowId: current.id, scanCount });
      continue;
    }
    const copies = await tx.workflow.findMany({
      where: { name: { startsWith: `${seed.name} (` } },
      orderBy: { insertedAt: 'asc' },
      select: { id: true, name: true, stepIds: true },
    });
    let existing = null;
    for (const copy of copies) {
      if (sameSteps(await loadSteps(tx, copy.stepIds), seed)) {
        existing = copy;
        break;
      }
    }
    if (existing) {
      plan.push({
        name: seed.name,
        action: 'already-installed',
        workflowId: current.id,
        scanCount,
        existingId: existing.id,
        installName: existing.name,
      });
      continue;
    }
    const suffix = label || `updated ${seedDigest(seed).slice(0, 8)}`;
    plan.push({
      name: seed.name,
      action: 'install',
      workflowId: current.id,
      scanCount,
      installName: `${seed.name} (${suffix})`,
    });
  }
  return plan;
}

/** Create the workflows the plan marks 'install'. Only creates rows; returns the created workflows. */
export async function applyBuiltinWorkflowUpdates(tx, plan, { seeds = DEFAULT_WORKFLOWS } = {}) {
  const created = [];
  for (const item of plan) {
    if (item.action !== 'install') continue;
    const seed = seeds.find((workflow) => workflow.name === item.name);
    const taken = await tx.workflow.findFirst({ where: { name: item.installName }, select: { id: true } });
    if (taken) throw new Error(`A workflow named "${item.installName}" already exists with different steps.`);
    const stepIds = await createSeedSteps(tx, seed);
    const saved = await tx.workflow.create({
      data: {
        name: item.installName,
        description:
          `${seed.description ?? ''}\n\nUpdated copy of the built-in ${seed.name} workflow; the original row is kept for the scans that use it.`.trim(),
        stepIds,
        extra: seed.extra || [],
      },
    });
    created.push({ id: saved.id, name: saved.name, stepIds });
  }
  return created;
}
