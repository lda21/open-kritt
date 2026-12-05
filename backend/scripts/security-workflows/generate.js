// Builds the security-coverage workflow seeds from ./definitions.js and
// ./fragments.js and merges them into the default workflow seed file.
//
// Seeds that this generator does not own (the original built-in workflows) are
// kept exactly as they are, in their original order; generated seeds follow them.

import fs from 'node:fs';

import { SECURITY_COVERAGE_WORKFLOWS } from './definitions.js';
import {
  analysisPrompt,
  completenessPrompt,
  findingOutputFormat,
  inventoryOutputFormat,
  inventoryPrompt,
  unitOutputFormat,
} from './fragments.js';

export const SEEDS_FILE_URL = new URL('../../src/lib/defaultWorkflowSeeds.json', import.meta.url);

const STEP_RESULTS_TABLE = 'workflows.step_results';
const VULNERABILITIES_TABLE = 'workflows.vulnerabilities';

export const GENERATED_WORKFLOW_NAMES = SECURITY_COVERAGE_WORKFLOWS.map(({ name }) => name);

export function buildSecurityWorkflowSeed(definition) {
  return {
    name: definition.name,
    description: definition.description,
    extra: [],
    levels: [
      {
        depth: 0,
        steps: [{ name: definition.steps.inventory, content: inventoryPrompt(definition) }],
        consumeAll: false,
        isLastStep: false,
        multiOutput: true,
        outputTable: STEP_RESULTS_TABLE,
        outputFormat: inventoryOutputFormat(definition),
      },
      {
        depth: 1,
        steps: [{ name: definition.steps.completeness, content: completenessPrompt(definition) }],
        consumeAll: true,
        isLastStep: false,
        multiOutput: true,
        outputTable: STEP_RESULTS_TABLE,
        outputFormat: unitOutputFormat(definition),
      },
      {
        depth: 2,
        steps: [{ name: definition.steps.analysis, content: analysisPrompt(definition) }],
        consumeAll: false,
        isLastStep: true,
        multiOutput: true,
        outputTable: VULNERABILITIES_TABLE,
        outputFormat: findingOutputFormat(),
      },
    ],
  };
}

export function buildSecurityWorkflowSeeds() {
  return SECURITY_COVERAGE_WORKFLOWS.map(buildSecurityWorkflowSeed);
}

export function mergeSeeds(existingSeeds, generatedSeeds = buildSecurityWorkflowSeeds()) {
  const generatedNames = new Set(generatedSeeds.map(({ name }) => name));
  return [...existingSeeds.filter(({ name }) => !generatedNames.has(name)), ...generatedSeeds];
}

export function renderSeedsFile(seeds) {
  return `${JSON.stringify(seeds, null, 2)}\n`;
}

export function readSeedsFileText(url = SEEDS_FILE_URL) {
  return fs.readFileSync(url, 'utf8');
}

// The exact file content the generator would write for the given current content.
export function expectedSeedsFileText(currentText = readSeedsFileText()) {
  return renderSeedsFile(mergeSeeds(JSON.parse(currentText)));
}
