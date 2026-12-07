import fs from 'node:fs';
import { prisma } from '../db.js';
import { STEP_RESULTS_TABLE, VULNERABILITIES_TABLE } from './constants.js';

export const DEFAULT_WORKFLOWS = JSON.parse(
  fs.readFileSync(new URL('./defaultWorkflowSeeds.json', import.meta.url), 'utf8')
);

export const DEFAULT_WORKFLOW_NAMES = DEFAULT_WORKFLOWS.map((workflow) => workflow.name);

export function isDefaultWorkflowName(name) {
  return DEFAULT_WORKFLOW_NAMES.includes(name);
}

// The step rows a built-in workflow seed installs, in workflow order.
export function seedStepRows(workflow) {
  const maxDepth = Math.max(...workflow.levels.map((l) => l.depth));
  const rows = [];
  for (const level of workflow.levels) {
    const isLastStep = level.isLastStep ?? level.depth === maxDepth;
    for (const step of level.steps) {
      rows.push({
        content: step.content,
        outputFormat: JSON.stringify(level.outputFormat),
        name: step.name,
        depth: level.depth,
        multiOutput: level.multiOutput,
        consumesAll: level.consumeAll ?? false,
        isLastStep,
        outputTable: level.outputTable || (isLastStep ? VULNERABILITIES_TABLE : STEP_RESULTS_TABLE),
      });
    }
  }
  return rows;
}

// Create new step rows for a seed; returns their ids in workflow order.
export async function createSeedSteps(tx, workflow) {
  const stepIds = [];
  for (const data of seedStepRows(workflow)) {
    const created = await tx.step.create({ data });
    stepIds.push(created.id);
  }
  return stepIds;
}

export async function ensureDefaultWorkflows(client = prisma) {
  return client.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext('open-kritt-default-workflows'))`;

    const installed = [];
    for (const workflow of DEFAULT_WORKFLOWS) {
      const existing = await tx.workflow.findFirst({
        where: { name: workflow.name },
        orderBy: { insertedAt: 'asc' },
        select: { id: true, stepIds: true },
      });
      if (existing?.stepIds?.length) {
        const stepCount = await tx.step.count({ where: { id: { in: existing.stepIds } } });
        if (stepCount === existing.stepIds.length) continue;
      }

      const stepIds = await createSeedSteps(tx, workflow);

      const data = { name: workflow.name, description: workflow.description, stepIds, extra: workflow.extra || [] };
      const saved = existing
        ? await tx.workflow.update({ where: { id: existing.id }, data })
        : await tx.workflow.create({ data });
      installed.push(saved.name);
    }

    return installed;
  });
}
