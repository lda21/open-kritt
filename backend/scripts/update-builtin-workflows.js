#!/usr/bin/env node
// Install updated built-in security-coverage workflows on an existing database.
//
// Dry run (default) prints what would happen; --apply creates the new rows.
// Existing workflow and step rows are never updated or deleted, so scans that
// reference them (and external-flow-analysis) are unaffected. See
// src/lib/builtinWorkflowUpdates.js for the method.
//
//   docker compose exec backend node scripts/update-builtin-workflows.js
//   docker compose exec backend node scripts/update-builtin-workflows.js --apply [--label "v1.5"]

import { prisma } from '../src/db.js';
import { applyBuiltinWorkflowUpdates, planBuiltinWorkflowUpdates } from '../src/lib/builtinWorkflowUpdates.js';

export function parseArgs(argv) {
  const options = { apply: false, label: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--apply') options.apply = true;
    else if (arg === '--dry-run') options.apply = false;
    else if (arg === '--label') {
      const value = argv[i + 1];
      if (!value || !/^[\w .:-]{1,40}$/.test(value)) {
        throw new Error('--label needs 1 to 40 letters, digits, spaces, dots, colons, dashes or underscores.');
      }
      options.label = value;
      i += 1;
    } else if (arg === '--help' || arg === '-h') options.help = true;
    else throw new Error(`Unknown argument: ${arg}`);
  }
  return options;
}

export function describePlan(plan) {
  return plan.map((item) => {
    const usage =
      item.scanCount === undefined ? '' : ` (current row #${item.workflowId}, used by ${item.scanCount} scan(s))`;
    switch (item.action) {
      case 'missing':
        return `${item.name}: not installed; normal startup seeding installs it`;
      case 'up-to-date':
        return `${item.name}: up to date${usage}`;
      case 'already-installed':
        return `${item.name}: updated copy already installed as #${item.existingId} "${item.installName}"${usage}`;
      default:
        return `${item.name}: install updated copy as "${item.installName}"${usage}`;
    }
  });
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    console.log('Usage: node scripts/update-builtin-workflows.js [--dry-run | --apply] [--label <text>]');
    return;
  }
  await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext('open-kritt-default-workflows'))`;
    const plan = await planBuiltinWorkflowUpdates(tx, { label: options.label });
    for (const line of describePlan(plan)) console.log(line);
    if (!options.apply) {
      console.log('Dry run: nothing was changed. Re-run with --apply to create the rows marked "install".');
      return;
    }
    const created = await applyBuiltinWorkflowUpdates(tx, plan);
    for (const workflow of created) console.log(`Created workflow #${workflow.id} "${workflow.name}"`);
    console.log(created.length ? `Created ${created.length} workflow(s).` : 'Nothing to install.');
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main()
    .catch((error) => {
      console.error(error.message || error);
      process.exitCode = 1;
    })
    .finally(() => prisma.$disconnect());
}
