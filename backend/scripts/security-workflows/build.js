#!/usr/bin/env node
// Regenerates the security-coverage workflow seeds in src/lib/defaultWorkflowSeeds.json.
//
//   npm run build:security-workflows          # write the seed file
//   npm run build:security-workflows -- --check   # exit 1 when the file is out of sync
//
// Edit ./definitions.js (per-workflow text) or ./fragments.js (shared text), then
// run this script and commit the regenerated JSON together with the source change.

import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

import { expectedSeedsFileText, GENERATED_WORKFLOW_NAMES, readSeedsFileText, SEEDS_FILE_URL } from './generate.js';

const seedsPath = fileURLToPath(SEEDS_FILE_URL);
const current = readSeedsFileText();
const expected = expectedSeedsFileText(current);

if (process.argv.includes('--check')) {
  if (current !== expected) {
    console.error(`${seedsPath} is out of sync with scripts/security-workflows; run npm run build:security-workflows.`);
    process.exit(1);
  }
  console.log(`${GENERATED_WORKFLOW_NAMES.length} security-coverage workflow seeds are in sync.`);
} else if (current === expected) {
  console.log(`${GENERATED_WORKFLOW_NAMES.length} security-coverage workflow seeds are already up to date.`);
} else {
  fs.writeFileSync(seedsPath, expected);
  console.log(`Wrote ${GENERATED_WORKFLOW_NAMES.length} security-coverage workflow seeds to ${seedsPath}.`);
}
