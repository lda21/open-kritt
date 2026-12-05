import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { test } from 'node:test';

import {
  buildSecurityWorkflowSeeds,
  expectedSeedsFileText,
  GENERATED_WORKFLOW_NAMES,
  mergeSeeds,
  renderSeedsFile,
  SEEDS_FILE_URL,
} from '../scripts/security-workflows/generate.js';
import { BUILTIN_KEYS, parseRefs } from '../src/lib/constants.js';
import { DEFAULT_WORKFLOWS, ensureDefaultWorkflows } from '../src/lib/defaultWorkflows.js';
import { validateWorkflow } from '../src/lib/validation.js';

const SECURITY_WORKFLOW_NAMES = [
  'security-coverage-authn-authz',
  'security-coverage-business-logic',
  'security-coverage-config-secrets',
  'security-coverage-dependencies',
  'security-coverage-cryptography',
  'security-coverage-availability',
  'security-coverage-controls-logging',
  'security-coverage-infrastructure',
  'security-coverage-cross-component',
];

// Contract B of the engineering brief, in the outputFormat mini-language. The
// backend requires `trigger_flow` to be an array on terminal steps.
const FINDING_CONTRACT = {
  title: 'string',
  summary: 'string',
  finding_class: 'string',
  vulnerability_type: 'string',
  cwe: 'string',
  asvs_requirements: 'array',
  file_path: 'string',
  line: 'number',
  evidence_locations: 'array',
  explanation: 'string',
  attack_scenario: 'string',
  preconditions: 'array',
  assumptions: 'array',
  malicious_actor: 'string',
  malicious_input_example: 'string',
  trigger_flow: 'array',
  confidence: 'string',
  verification_needed: 'string',
  recommendation: 'string',
};

const COMMON_UNIT_FIELDS = ['id', 'kind', 'title', 'locations', 'scope', 'rationale', 'origin'];

// SHA-256 of JSON.stringify(seed, null, 2) for the workflows shipped before the
// security-coverage seeds. They must never change.
const PINNED_SEEDS = [
  ['external-flow-analysis', '9b413927171e304a5fc86b3bfa026585564c84955a70ccaee13cdfb12e30aa0b'],
  ['Cosmos ABCI Panic Halt Review', '6fa5525c44aad7f300d41fa292d385a7b53422d18a06435f448215f155829e82'],
];

const securitySeeds = () => DEFAULT_WORKFLOWS.filter(({ name }) => name.startsWith('security-coverage-'));

function validateSeed(seed) {
  return validateWorkflow({
    name: seed.name,
    description: seed.description,
    levels: seed.levels.map((level) => ({
      depth: level.depth,
      multiOutput: level.multiOutput,
      consumesAll: level.consumeAll,
      outputFormat: level.outputFormat,
      steps: level.steps,
    })),
  });
}

test('committed security-coverage seeds are in sync with the generator', () => {
  const committed = fs.readFileSync(SEEDS_FILE_URL, 'utf8');
  assert.equal(committed, expectedSeedsFileText(committed), 'run npm run build:security-workflows');
  assert.deepEqual(GENERATED_WORKFLOW_NAMES, SECURITY_WORKFLOW_NAMES);
  assert.deepEqual(securitySeeds(), buildSecurityWorkflowSeeds());
});

test('generator merge keeps foreign seeds first, in order, and is idempotent', () => {
  const foreign = [{ name: 'b' }, { name: 'a' }];
  const generated = buildSecurityWorkflowSeeds();
  const stale = { ...generated[0], description: 'stale' };
  const merged = mergeSeeds([foreign[0], stale, foreign[1]], generated);
  assert.deepEqual(
    merged.map(({ name }) => name),
    ['b', 'a', ...SECURITY_WORKFLOW_NAMES]
  );
  assert.equal(merged[2].description, generated[0].description);
  assert.equal(renderSeedsFile(mergeSeeds(merged, generated)), renderSeedsFile(merged));
});

test('existing seeded workflows stay byte-identical', () => {
  PINNED_SEEDS.forEach(([name, digest], index) => {
    const seed = DEFAULT_WORKFLOWS[index];
    assert.equal(seed.name, name);
    assert.equal(
      crypto
        .createHash('sha256')
        .update(JSON.stringify(seed, null, 2))
        .digest('hex'),
      digest
    );
  });
});

test('every security-coverage seed passes the API workflow validation', () => {
  assert.equal(securitySeeds().length, SECURITY_WORKFLOW_NAMES.length);
  for (const seed of securitySeeds()) {
    const validated = validateSeed(seed);
    assert.equal(validated.maxDepth, 2, seed.name);
    assert.deepEqual(validated.extraKeys, [], seed.name);
    assert.deepEqual(
      validated.levels.map((level) => level.consumesAll),
      [false, true, false],
      seed.name
    );
  }
});

test('security-coverage seeds use the inventory, completeness, analysis structure', () => {
  for (const seed of securitySeeds()) {
    assert.deepEqual(seed.extra, [], seed.name);
    assert.deepEqual(
      seed.levels.map((level) => level.depth),
      [0, 1, 2],
      seed.name
    );
    assert.ok(
      seed.levels.every((level) => level.steps.length === 1),
      seed.name
    );
    const [inventory, completeness, analysis] = seed.levels;

    assert.equal(inventory.multiOutput, true, seed.name);
    assert.equal(inventory.consumeAll, false, seed.name);
    assert.equal(inventory.isLastStep, false, seed.name);
    assert.equal(inventory.outputTable, 'workflows.step_results', seed.name);

    assert.equal(completeness.multiOutput, true, seed.name);
    assert.equal(completeness.consumeAll, true, seed.name);
    assert.equal(completeness.isLastStep, false, seed.name);
    assert.equal(completeness.outputTable, 'workflows.step_results', seed.name);

    assert.equal(analysis.multiOutput, true, seed.name);
    assert.equal(analysis.consumeAll, false, seed.name);
    assert.equal(analysis.isLastStep, true, seed.name);
    assert.equal(analysis.outputTable, 'workflows.vulnerabilities', seed.name);
  }
});

test('analysis steps emit exactly the structured security finding contract', () => {
  for (const seed of securitySeeds()) {
    assert.deepEqual(seed.levels[2].outputFormat, FINDING_CONTRACT, seed.name);
    const prompt = seed.levels[2].steps[0].content;
    for (const key of Object.keys(FINDING_CONTRACT)) assert.ok(prompt.includes(`\`${key}\``), `${seed.name}: ${key}`);
  }
});

test('inventory and completeness steps carry matching unit fields', () => {
  for (const seed of securitySeeds()) {
    const inventory = seed.levels[0].outputFormat;
    const units = seed.levels[1].outputFormat;
    for (const field of COMMON_UNIT_FIELDS) {
      assert.ok(`inventory_unit_${field}` in inventory, `${seed.name}: inventory_unit_${field}`);
      assert.ok(`unit_${field}` in units, `${seed.name}: unit_${field}`);
    }
    assert.equal(inventory.inventory_unit_locations, 'array', seed.name);
    assert.equal(units.completeness_evidence, 'string', seed.name);
    assert.deepEqual(
      Object.entries(inventory).map(([key, type]) => [key.replace(/^inventory_unit_/, 'unit_'), type]),
      Object.entries(units).filter(([key]) => key !== 'completeness_evidence'),
      seed.name
    );
    assert.ok(
      Object.keys(inventory).every((key) => key.startsWith('inventory_unit_')),
      seed.name
    );
  }
});

test('prompts reference the scan context, the batch and every unit field', () => {
  const scanVariables = ['repo_full', 'commit_sha', 'repo_scope', 'dependencies', 'configuration'];
  for (const seed of securitySeeds()) {
    const [inventory, completeness, analysis] = seed.levels.map((level) => level.steps[0].content);
    for (const prompt of [inventory, completeness, analysis]) {
      const refs = new Set(parseRefs(prompt));
      for (const key of scanVariables) assert.ok(refs.has(key), `${seed.name}: ${key}`);
    }

    assert.ok(parseRefs(completeness).includes('multi_output_depth_0'), seed.name);
    assert.match(completeness, /completeness_check/);
    assert.match(completeness, /`confirmed`/);
    assert.match(completeness, /Never drop a valid unit/);

    const analysisRefs = new Set(parseRefs(analysis));
    for (const key of Object.keys(seed.levels[1].outputFormat)) {
      assert.ok(analysisRefs.has(key), `${seed.name}: analysis prompt should reference ${key}`);
    }
    for (const ref of analysisRefs) {
      assert.ok(BUILTIN_KEYS.includes(ref) || ref in seed.levels[1].outputFormat, `${seed.name}: ${ref}`);
    }
  }
});

test('analysis prompts permit missing controls, forbid deferral and request CWE and ASVS mapping', () => {
  for (const seed of securitySeeds()) {
    const prompt = seed.levels[2].steps[0].content;
    for (const findingClass of ['vulnerability', 'missing_control', 'insecure_configuration', 'vulnerable_component']) {
      assert.ok(prompt.includes(`\`${findingClass}\``), `${seed.name}: ${findingClass}`);
    }
    assert.match(prompt, /findings, not hypotheticals/);
    assert.match(prompt, /Do not defer a weakness to another unit/);
    assert.match(prompt, /search: <pattern> in <scope> -> <n> matches/);
    assert.match(prompt, /CWE-<number>/);
    assert.match(prompt, /V<chapter>\.<section>\.<requirement>/);
    for (let chapter = 1; chapter <= 17; chapter += 1) assert.match(prompt, new RegExp(`\\bV${chapter} [A-Z]`));
    assert.match(prompt, /`none`, `runtime`, `human` or `tool`/);
    assert.match(prompt, /Return a stub only when this unit has no weakness/);
    assert.doesNotMatch(
      prompt,
      /Do not report[^.]*hypothetical|unsupported configuration or unproven assumptions|developer-only tools/i
    );
  }
});

test('the dependencies workflow takes advisory claims only from supplied data', () => {
  const seed = DEFAULT_WORKFLOWS.find(({ name }) => name === 'security-coverage-dependencies');
  const [inventory, , analysis] = seed.levels.map((level) => level.steps[0].content);
  assert.match(inventory, /deterministic_tools\.sca/);
  assert.match(inventory, /Never create a `component` unit from memory/);
  assert.match(analysis, /may come ONLY from advisory data supplied in the runtime configuration/);
  assert.match(analysis, /Never assert an advisory identifier, an affected range or a fixed version from memory/);
  assert.match(analysis, /set `verification_needed` to `tool`/);
  assert.match(analysis, /Reachability/);
});

test('the infrastructure workflow returns a stub instead of guessing when no files exist', () => {
  const seed = DEFAULT_WORKFLOWS.find(({ name }) => name === 'security-coverage-infrastructure');
  assert.match(seed.levels[0].steps[0].content, /contains no infrastructure or pipeline files, return a stub/);
});

function fakeDefaultWorkflowClient(installedNames) {
  let nextId = 1n;
  const workflows = new Map(installedNames.map((name) => [name, { id: nextId++, name, stepIds: [nextId++] }]));
  const calls = { createdWorkflows: [], updatedWorkflows: [], createdSteps: [] };
  const tx = {
    $executeRaw: async () => 0,
    workflow: {
      findFirst: async ({ where }) => workflows.get(where.name) ?? null,
      create: async ({ data }) => {
        calls.createdWorkflows.push(data);
        const saved = { id: nextId++, ...data };
        workflows.set(data.name, saved);
        return saved;
      },
      update: async ({ data }) => {
        calls.updatedWorkflows.push(data);
        return data;
      },
    },
    step: {
      count: async ({ where }) => where.id.in.length,
      create: async ({ data }) => {
        const saved = { id: nextId++, ...data };
        calls.createdSteps.push(saved);
        return saved;
      },
    },
  };
  return { client: { $transaction: async (callback) => callback(tx) }, calls };
}

test('seeding installs the new workflows on deployments that already have the original ones', async () => {
  const { client, calls } = fakeDefaultWorkflowClient(PINNED_SEEDS.map(([name]) => name));

  const installed = await ensureDefaultWorkflows(client);
  assert.deepEqual(installed, SECURITY_WORKFLOW_NAMES);
  assert.deepEqual(calls.updatedWorkflows, []);
  assert.deepEqual(
    calls.createdWorkflows.map(({ name }) => name),
    SECURITY_WORKFLOW_NAMES
  );
  assert.equal(calls.createdSteps.length, SECURITY_WORKFLOW_NAMES.length * 3);

  for (const workflow of calls.createdWorkflows) {
    const steps = workflow.stepIds.map((id) => calls.createdSteps.find((step) => step.id === id));
    assert.deepEqual(
      steps.map(({ depth, consumesAll, isLastStep, multiOutput, outputTable }) => [
        depth,
        consumesAll,
        isLastStep,
        multiOutput,
        outputTable,
      ]),
      [
        [0, false, false, true, 'workflows.step_results'],
        [1, true, false, true, 'workflows.step_results'],
        [2, false, true, true, 'workflows.vulnerabilities'],
      ],
      workflow.name
    );
    assert.deepEqual(JSON.parse(steps[2].outputFormat), FINDING_CONTRACT, workflow.name);
    assert.deepEqual(workflow.extra, [], workflow.name);
  }

  assert.deepEqual(await ensureDefaultWorkflows(client), []);
  assert.equal(calls.createdWorkflows.length, SECURITY_WORKFLOW_NAMES.length);
});
