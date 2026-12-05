import assert from 'node:assert/strict';
import { once } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

import { createApp } from '../src/app.js';
import { prisma } from '../src/db.js';
import { serializeScan, serializeSeverityRanker, serializeVulnerability } from '../src/lib/serialize.js';
import {
  DEFAULT_SEVERITY_RANKER_MODE,
  SEVERITY_RANKER_MODES,
  parseSeverityRankerMode,
  storedSeverityRankerMode,
} from '../src/lib/severityRankerMode.js';
import { ValidationError, validateScan, validateSeverityRanker } from '../src/lib/validation.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const migrationPath = path.resolve(here, '../../database/init/035_severity_ranker_mode.sql');
const schemaPath = path.resolve(here, '../prisma/schema.prisma');

const scanBody = {
  workflowId: '1',
  postScriptId: '1',
  repo_kind: 'remote',
  repo_full: 'https://github.com/org/repo',
  commit_sha: 'HEAD',
  model: 'example-model',
  harness: 'codex',
  severity_ranker: 'Rank by impact.',
};

async function requestApp(urlPath, options) {
  const server = createApp().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  try {
    const response = await fetch(`http://127.0.0.1:${port}${urlPath}`, options);
    const text = await response.text();
    return { status: response.status, body: text ? JSON.parse(text) : null };
  } finally {
    await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
}

function stubPrisma(t, model, method, implementation) {
  const original = prisma[model][method];
  prisma[model][method] = implementation;
  t.after(() => {
    prisma[model][method] = original;
  });
}

function rankerRow(overrides = {}) {
  return {
    id: 5n,
    name: 'House rules',
    description: null,
    content: '- High: account takeover',
    mode: 'bug_bounty',
    insertedAt: new Date('2026-01-01T00:00:00Z'),
    updatedAt: new Date('2026-01-01T00:00:00Z'),
    ...overrides,
  };
}

test('severity ranker modes default to bug bounty and accept only known values', () => {
  assert.deepEqual(SEVERITY_RANKER_MODES, ['bug_bounty', 'neutral']);
  assert.equal(DEFAULT_SEVERITY_RANKER_MODE, 'bug_bounty');
  const errors = [];
  const push = (field, message) => errors.push({ field, message });
  assert.equal(parseSeverityRankerMode(undefined, 'mode', push), undefined);
  assert.equal(parseSeverityRankerMode(null, 'mode', push), undefined);
  assert.equal(parseSeverityRankerMode('  ', 'mode', push), undefined);
  assert.equal(parseSeverityRankerMode(' Neutral ', 'mode', push), 'neutral');
  assert.equal(parseSeverityRankerMode('BUG_BOUNTY', 'mode', push), 'bug_bounty');
  assert.deepEqual(errors, []);
  assert.equal(parseSeverityRankerMode('triage', 'mode', push), undefined);
  assert.equal(parseSeverityRankerMode(1, 'mode', push), undefined);
  assert.deepEqual(
    errors.map((error) => error.field),
    ['mode', 'mode']
  );
  assert.match(errors[0].message, /bug_bounty, neutral/);
  assert.equal(storedSeverityRankerMode(undefined), 'bug_bounty');
  assert.equal(storedSeverityRankerMode('unexpected'), 'bug_bounty');
  assert.equal(storedSeverityRankerMode('neutral'), 'neutral');
});

test('validateSeverityRanker keeps mode optional for existing clients and validates it when sent', () => {
  const legacy = validateSeverityRanker({ name: 'baseline', content: '1. rule' });
  assert.deepEqual(legacy, { name: 'baseline', description: null, content: '1. rule' });
  assert.equal(Object.hasOwn(legacy, 'mode'), false);

  assert.equal(validateSeverityRanker({ name: 'n', content: 'c', mode: 'neutral' }).mode, 'neutral');
  assert.equal(validateSeverityRanker({ name: 'n', content: 'c', mode: 'bug_bounty' }).mode, 'bug_bounty');
  assert.throws(
    () => validateSeverityRanker({ name: 'n', content: 'c', mode: 'cvss' }),
    (error) => error instanceof ValidationError && error.errors.some((entry) => entry.field === 'mode')
  );
});

test('validateScan carries the severity ranker mode and defaults to bug bounty', () => {
  assert.equal(validateScan(scanBody).severityRankerMode, 'bug_bounty');
  assert.equal(validateScan({ ...scanBody, severity_ranker_mode: 'neutral' }).severityRankerMode, 'neutral');
  assert.equal(validateScan({ ...scanBody, severityRankerMode: 'NEUTRAL' }).severityRankerMode, 'neutral');
  assert.throws(
    () => validateScan({ ...scanBody, severity_ranker_mode: 'bounty' }),
    (error) => error instanceof ValidationError && error.errors.some((entry) => entry.field === 'severity_ranker_mode')
  );
  // The mode is a scan column, not a configuration key, so prompts that render
  // {{configuration}} stay unchanged.
  assert.deepEqual(validateScan({ ...scanBody, severity_ranker_mode: 'neutral' }).configuration, {});
});

test('serializers return the ranker and scan modes', () => {
  assert.equal(serializeSeverityRanker(rankerRow()).mode, 'bug_bounty');
  assert.equal(serializeSeverityRanker(rankerRow({ mode: 'neutral' })).mode, 'neutral');
  assert.equal(serializeSeverityRanker(rankerRow({ mode: undefined })).mode, 'bug_bounty');

  const scan = {
    id: 9n,
    workflowId: 1n,
    postScriptId: 1n,
    repoFull: 'org/repo',
    repoKind: 'remote',
    commitSha: 'HEAD',
    repoScope: 'full repository',
    dependencies: [],
    configuration: {},
    model: 'm',
    modelProvider: 'codex',
    harness: 'codex',
    status: 'completed',
    severityRanker: 'rules',
    severityRankerMode: 'neutral',
    insertedAt: new Date(),
    updatedAt: new Date(),
  };
  assert.equal(serializeScan(scan, {}).severityRankerMode, 'neutral');
  assert.equal(serializeScan({ ...scan, severityRankerMode: undefined }, {}).severityRankerMode, 'bug_bounty');
});

test('neutral findings serialize with null rewards and the neutral rank response', () => {
  const vulnerability = serializeVulnerability({
    id: 3n,
    scanId: 9n,
    rank: 1,
    jsonAnswer: { summary: 'No CSRF defence on a state-changing form' },
    bountyRank: 1,
    bountyRankImpactLevel: 'medium',
    bountyRankMinimumReward: null,
    bountyRankMaximumReward: null,
    bountyRankReasoning: 'Forgeable state change for any signed-in victim.',
    rankRootBug: 'Missing anti-forgery token validation',
    bountyRankMissingFromPrompt: null,
    bountyRankResponse: { ranker_mode: 'neutral', finding_class: 'missing_control', exploitability: 'likely' },
  });
  assert.equal(vulnerability.bountyRank.impactLevel, 'medium');
  assert.equal(vulnerability.bountyRank.minimumReward, null);
  assert.equal(vulnerability.bountyRank.maximumReward, null);
  assert.equal(vulnerability.bountyRank.missingFromPrompt, null);
  assert.equal(vulnerability.bountyRank.response.finding_class, 'missing_control');
});

test('severity ranker API accepts, returns and preserves the mode', async (t) => {
  const writes = [];
  stubPrisma(t, 'severityRanker', 'create', async ({ data }) => {
    writes.push({ op: 'create', data });
    return rankerRow({ ...data, mode: data.mode ?? 'bug_bounty' });
  });
  stubPrisma(t, 'severityRanker', 'findUnique', async () => rankerRow({ mode: 'neutral' }));
  stubPrisma(t, 'severityRanker', 'update', async ({ data }) => {
    writes.push({ op: 'update', data });
    return rankerRow({ mode: 'neutral', ...data });
  });

  const json = (body) => ({
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });

  const created = await requestApp('/api/severity-rankers', json({ name: 'Neutral', content: 'c', mode: 'neutral' }));
  assert.equal(created.status, 201);
  assert.equal(created.body.mode, 'neutral');
  assert.equal(writes.at(-1).data.mode, 'neutral');

  const legacy = await requestApp('/api/severity-rankers', json({ name: 'Legacy', content: 'c' }));
  assert.equal(legacy.status, 201);
  assert.equal(legacy.body.mode, 'bug_bounty');
  assert.equal(Object.hasOwn(writes.at(-1).data, 'mode'), false);

  const invalid = await requestApp('/api/severity-rankers', json({ name: 'Bad', content: 'c', mode: 'payout' }));
  assert.equal(invalid.status, 422);
  assert.equal(invalid.body.errors[0].field, 'mode');

  // An older client that omits mode on update must not reset a neutral ranker.
  const updated = await requestApp('/api/severity-rankers/5', {
    ...json({ name: 'Renamed', content: 'c2' }),
    method: 'PUT',
  });
  assert.equal(updated.status, 200);
  assert.equal(updated.body.mode, 'neutral');
  assert.equal(Object.hasOwn(writes.at(-1).data, 'mode'), false);

  const fetched = await requestApp('/api/severity-rankers/5');
  assert.equal(fetched.body.mode, 'neutral');
});

test('scan creation rejects an unknown severity ranker mode before touching the database', async () => {
  const response = await requestApp('/api/scans', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...scanBody, severity_ranker_mode: 'payout' }),
  });
  assert.equal(response.status, 422);
  assert.ok(response.body.errors.some((entry) => entry.field === 'severity_ranker_mode'));
});

test('migration 035 adds both mode columns additively with guarded check constraints', () => {
  const sql = fs.readFileSync(migrationPath, 'utf8');
  assert.match(
    sql,
    /ALTER TABLE public\.severity_rankers\s+ADD COLUMN IF NOT EXISTS mode text NOT NULL DEFAULT 'bug_bounty'/
  );
  assert.match(
    sql,
    /ALTER TABLE public\.scans\s+ADD COLUMN IF NOT EXISTS severity_ranker_mode text NOT NULL DEFAULT 'bug_bounty'/
  );
  for (const [constraint, table, column] of [
    ['severity_rankers_mode_check', 'severity_rankers', 'mode'],
    ['scans_severity_ranker_mode_check', 'scans', 'severity_ranker_mode'],
  ]) {
    assert.match(
      sql,
      new RegExp(
        `IF NOT EXISTS \\([\\s\\S]*?conname = '${constraint}'[\\s\\S]*?conrelid = 'public\\.${table}'::regclass[\\s\\S]*?\\) THEN[\\s\\S]*?ADD CONSTRAINT ${constraint}\\s+CHECK \\(${column} IN \\('bug_bounty', 'neutral'\\)\\)`
      )
    );
  }
  assert.doesNotMatch(sql, /\bDROP\b/i);
  assert.doesNotMatch(sql, /\bUPDATE\b|\bDELETE\b/i, 'existing rankers and scans keep their content');
});

test('Prisma schema maps both mode columns with the bug bounty default', () => {
  const schema = fs.readFileSync(schemaPath, 'utf8');
  const modelBlock = (name) => {
    const start = schema.indexOf(`model ${name} {`);
    assert.notEqual(start, -1, `model ${name} must exist`);
    return schema.slice(start, schema.indexOf('\n}\n', start));
  };
  assert.match(modelBlock('SeverityRanker'), /\n\s+mode\s+String\s+@default\("bug_bounty"\)\n/);
  assert.match(
    modelBlock('Scan'),
    /\n\s+severityRankerMode String @default\("bug_bounty"\) @map\("severity_ranker_mode"\)\n/
  );
});
