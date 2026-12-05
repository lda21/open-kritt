#!/usr/bin/env node
// Lints built-in workflow prompts for hygiene problems (see ./promptLint.js).
//
//   npm run lint:workflow-prompts                      # lint src/lib/defaultWorkflowSeeds.json
//   npm run lint:workflow-prompts -- path/to/seeds.json   # lint other seed-format files
//
// Set WORKFLOW_PROMPT_DENYLIST_FILE to a file with one token per line to also fail
// on any operator-supplied token (case-insensitive). Exit codes: 0 clean,
// 1 violations, 2 configuration error (for example an unreadable denylist).

import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

import { SEEDS_FILE_URL } from './generate.js';
import { denylistFromEnv, formatViolations, lintWorkflowSeeds, PROMPT_DENYLIST_ENV } from './promptLint.js';

const files = process.argv.slice(2).filter((arg) => !arg.startsWith('--'));
const targets = files.length ? files : [fileURLToPath(SEEDS_FILE_URL)];

let denylist;
try {
  denylist = denylistFromEnv();
} catch (error) {
  console.error(`${PROMPT_DENYLIST_ENV}: ${error.message}`);
  process.exit(2);
}

let violations = [];
let seedCount = 0;
for (const target of targets) {
  let seeds;
  try {
    seeds = JSON.parse(fs.readFileSync(target, 'utf8'));
  } catch (error) {
    console.error(`Cannot read workflow seeds from ${target}: ${error.message}`);
    process.exit(2);
  }
  if (!Array.isArray(seeds)) {
    console.error(`${target} must contain a JSON array of workflow seeds.`);
    process.exit(2);
  }
  seedCount += seeds.length;
  violations = violations.concat(lintWorkflowSeeds(seeds, { denylist }));
}

if (violations.length) {
  console.error(formatViolations(violations));
  console.error(`${violations.length} prompt hygiene violation(s) in ${seedCount} workflow seed(s).`);
  process.exit(1);
}
console.log(
  `${seedCount} workflow seed(s) passed the prompt hygiene lint${denylist ? ` and the ${denylist.length}-entry operator denylist` : ''}.`
);
