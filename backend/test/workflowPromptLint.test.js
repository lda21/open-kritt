import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  availableVariablesByDepth,
  denylistFromEnv,
  hygieneViolations,
  isSecretLikeLiteral,
  lintWorkflowSeed,
  lintWorkflowSeeds,
  loadPromptDenylist,
  PROMPT_DENYLIST_ENV,
} from '../scripts/security-workflows/promptLint.js';
import { DEFAULT_WORKFLOWS } from '../src/lib/defaultWorkflows.js';

const backendDir = fileURLToPath(new URL('..', import.meta.url));
const lintCli = path.join(backendDir, 'scripts', 'security-workflows', 'lint.js');
const buildCli = path.join(backendDir, 'scripts', 'security-workflows', 'build.js');

function tempFile(t, name, content) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'workflow-prompt-lint-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, name);
  fs.writeFileSync(file, content);
  return file;
}

function seedWith(prompts, { consumeAll = false } = {}) {
  const finding = {
    explanation: 'string',
    file_path: 'string',
    line: 'number',
    malicious_input_example: 'string',
    summary: 'string',
    trigger_flow: 'array',
    vulnerability_type: 'string',
    malicious_actor: 'string',
  };
  return {
    name: 'lint-fixture',
    description: 'Fixture workflow for the prompt lint.',
    extra: [],
    levels: [
      {
        depth: 0,
        steps: [{ name: 'Inventory', content: prompts[0] }],
        consumeAll: false,
        isLastStep: false,
        multiOutput: true,
        outputTable: 'workflows.step_results',
        outputFormat: { item_name: 'string' },
      },
      {
        depth: 1,
        steps: [{ name: 'Check', content: prompts[1] }],
        consumeAll,
        isLastStep: false,
        multiOutput: true,
        outputTable: 'workflows.step_results',
        outputFormat: { checked_name: 'string' },
      },
      {
        depth: 2,
        steps: [{ name: 'Analyze', content: prompts[2] }],
        consumeAll: false,
        isLastStep: true,
        multiOutput: true,
        outputTable: 'workflows.vulnerabilities',
        outputFormat: finding,
      },
    ],
  };
}

const rules = (violations) => [...new Set(violations.map(({ rule }) => rule))].sort();

test('every shipped workflow seed passes the prompt hygiene lint', () => {
  assert.deepEqual(lintWorkflowSeeds(DEFAULT_WORKFLOWS), []);
});

test(
  'shipped workflow seeds contain no operator denylist tokens',
  { skip: !process.env[PROMPT_DENYLIST_ENV] && `${PROMPT_DENYLIST_ENV} is not set` },
  () => {
    assert.deepEqual(lintWorkflowSeeds(DEFAULT_WORKFLOWS, { denylist: denylistFromEnv() }), []);
  }
);

// Fake secret-shaped values are assembled at run time so that no credential-like
// literal is committed, even as a test fixture.
const FAKE_CLOUD_KEY = ['AK', 'IA', 'Q'.repeat(16)].join('');
const FAKE_HIGH_ENTROPY = ['Zx9#kQ2!', 'vB7@pL4$', 'wR8m'].join('');
const FAKE_HEX_KEY = '0123456789abcdef'.repeat(2);

test('hygiene lint flags absolute paths, routes, URLs, file names and secret literals', () => {
  const cases = [
    ['Read the file at /etc/passwd before starting.', 'absolute-path'],
    ['The checkout lives in /workspace/service.', 'absolute-path'],
    ['Look under ~/projects/app for the code.', 'absolute-path'],
    ['Inspect C:\\inetpub\\wwwroot for files.', 'absolute-path'],
    ['Check the handler for /api/v1/users/{id} first.', 'route-path'],
    ['Focus on the "/admin" operation.', 'route-path'],
    ['Compare with https://example.test/login?next=1 output.', 'route-path'],
    ['Start with server.js and the routes.', 'file-name'],
    ['Then open config/settings.yaml.', 'file-name'],
    ['Check whether a .env file exists.', 'file-name'],
    [`The key is "${FAKE_CLOUD_KEY}" here.`, 'secret-literal'],
    [`Compare against \`${FAKE_HIGH_ENTROPY}\` first.`, 'secret-literal'],
    ['The session secret is "keyboard cat".', 'secret-literal'],
    ['Look for password = "letmein1" assignments.', 'secret-literal'],
    [`Signing key "${FAKE_HEX_KEY}".`, 'secret-literal'],
  ];
  for (const [text, rule] of cases) {
    assert.ok(
      hygieneViolations(text).some((violation) => violation.rule === rule),
      `${rule} expected for: ${text}`
    );
  }
});

test('hygiene lint accepts generic security prose', () => {
  const clean = [
    'Cite `path:line` or `path:start-end` locations and write `search: <pattern> in <scope> -> <n> matches`.',
    'Map each read/write and input/output pair, and check CI/CD pipelines and I/O on the event loop.',
    'Use `CWE-<number>` and ASVS identifiers such as `V6.3.1`; set `verification_needed` to `tool`.',
    'Read `deterministic_tools.sca` from the runtime configuration, e.g. a list of advisories.',
    'Check the cookie attributes Secure, HttpOnly and SameSite, and the `inventory_unit_<name>` fields.',
    'Rename `completeness_evidence` to `confirmed`; never create a unit from memory.',
  ];
  for (const text of clean) assert.deepEqual(hygieneViolations(text), [], text);
  assert.equal(isSecretLikeLiteral('completeness_evidence'), false);
  assert.equal(isSecretLikeLiteral('multi_output_depth_0'), false);
});

test('variable rule follows depth availability and consume-all collapsing', () => {
  const ok = seedWith(['List {{repo_full}}.', 'Check {{item_name}}.', 'Analyze {{checked_name}} {{item_name}}.']);
  assert.deepEqual(lintWorkflowSeed(ok), []);

  const unknown = seedWith(['List {{repo_full}} {{item_name}}.', 'Check {{item_name}}.', 'Analyze {{checked_name}}.']);
  const unknownViolations = lintWorkflowSeed(unknown);
  assert.ok(unknownViolations.some(({ rule }) => rule === 'variable'));
  assert.ok(unknownViolations.some(({ rule }) => rule === 'validation'));

  const collapsed = seedWith(
    ['List {{repo_full}}.', 'Check {{multi_output_depth_0}}.', 'Analyze {{checked_name}} {{item_name}}.'],
    { consumeAll: true }
  );
  assert.deepEqual(
    lintWorkflowSeed(collapsed)
      .filter(({ rule }) => rule === 'variable')
      .map(({ message }) => message),
    ['{{item_name}} is not available at depth 2.']
  );

  const levels = collapsed.levels.map((level) => ({ ...level, consumesAll: level.consumeAll }));
  const available = availableVariablesByDepth(levels);
  assert.ok(available.get(2).has('multi_output_depth_0'));
  assert.ok(!available.get(2).has('item_name'));

  const extra = seedWith(['List {{extra.goal}}.', 'Check {{item_name}}.', 'Analyze {{checked_name}}.']);
  assert.deepEqual(rules(lintWorkflowSeed(extra)), ['variable']);
  assert.deepEqual(lintWorkflowSeed(extra, { allowExtra: true }), []);
});

test('lint reports API validation failures', () => {
  const seed = seedWith(['List items.', 'Check {{item_name}}.', 'Analyze {{checked_name}}.']);
  delete seed.levels[2].outputFormat.trigger_flow;
  assert.ok(lintWorkflowSeed(seed).some(({ rule, message }) => rule === 'validation' && /trigger_flow/.test(message)));
});

test('operator denylist is case-insensitive, ignores comments and never echoes tokens', (t) => {
  const file = tempFile(t, 'denylist.txt', '# operator tokens\n\nAcme-Widget\n  routecensus  \n');
  const denylist = loadPromptDenylist(file);
  assert.deepEqual(denylist, [
    { token: 'acme-widget', line: 3 },
    { token: 'routecensus', line: 4 },
  ]);

  const seed = seedWith(['List the ACME-WIDGET routes.', 'Check {{item_name}}.', 'Analyze {{checked_name}}.']);
  const violations = lintWorkflowSeed(seed, { denylist });
  assert.deepEqual(
    violations.map(({ rule, location }) => [rule, location]),
    [['denylist', 'levels[depth=0].steps[0].content']]
  );
  assert.match(violations[0].message, /line 3/);
  assert.doesNotMatch(JSON.stringify(violations), /acme/i);

  assert.deepEqual(lintWorkflowSeed(seed, { denylist: [{ token: 'unrelated', line: 1 }] }), []);
});

test('operator denylist fails closed when it cannot be used', (t) => {
  assert.equal(denylistFromEnv({}), null);
  assert.equal(denylistFromEnv({ [PROMPT_DENYLIST_ENV]: '' }), null);
  const empty = tempFile(t, 'empty.txt', '# only a comment\n\n');
  assert.throws(() => denylistFromEnv({ [PROMPT_DENYLIST_ENV]: empty }), /contains no tokens/);
  assert.throws(() => loadPromptDenylist(path.join(path.dirname(empty), 'missing.txt')), /Cannot read/);
  const file = tempFile(t, 'list.txt', 'Token\n');
  assert.deepEqual(denylistFromEnv({ [PROMPT_DENYLIST_ENV]: file }), [{ token: 'token', line: 1 }]);
});

function runCli(script, args, env) {
  const childEnv = { ...process.env, ...env };
  if (env && env[PROMPT_DENYLIST_ENV] === undefined) delete childEnv[PROMPT_DENYLIST_ENV];
  return spawnSync(process.execPath, [script, ...args], { cwd: backendDir, env: childEnv, encoding: 'utf8' });
}

test('lint command applies the operator denylist from the environment', (t) => {
  const hit = tempFile(t, 'hit.txt', 'ROUTE CENSUS\n');
  const failed = runCli(lintCli, [], { [PROMPT_DENYLIST_ENV]: hit });
  assert.equal(failed.status, 1, failed.stderr);
  assert.match(failed.stderr, /\[denylist\] contains the operator denylist entry on line 1/);
  assert.doesNotMatch(failed.stdout + failed.stderr, /route census/i);

  const miss = tempFile(t, 'miss.txt', 'a-token-that-appears-nowhere\n');
  const passed = runCli(lintCli, [], { [PROMPT_DENYLIST_ENV]: miss });
  assert.equal(passed.status, 0, passed.stderr);
  assert.match(passed.stdout, /1-entry operator denylist/);

  const broken = runCli(lintCli, [], { [PROMPT_DENYLIST_ENV]: path.join(path.dirname(miss), 'absent.txt') });
  assert.equal(broken.status, 2);

  const plain = runCli(lintCli, [], { [PROMPT_DENYLIST_ENV]: undefined });
  assert.equal(plain.status, 0, plain.stderr);
});

test('lint command checks other seed files and fails on violations', (t) => {
  const seed = seedWith(['Open /srv/app/server.js first.', 'Check {{item_name}}.', 'Analyze {{checked_name}}.']);
  const file = tempFile(t, 'seeds.json', JSON.stringify([seed]));
  const result = runCli(lintCli, [file], { [PROMPT_DENYLIST_ENV]: undefined });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /\[absolute-path\]/);
  assert.match(result.stderr, /\[file-name\]/);
});

test('generator check command passes on the committed seed file', () => {
  const result = runCli(buildCli, ['--check']);
  assert.equal(result.status, 0, result.stderr);
});
