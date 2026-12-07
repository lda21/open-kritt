import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { test } from 'node:test';

import {
  DEFAULT_SEVERITY_RANKERS,
  ensureDefaultSeverityRankers,
  isDefaultSeverityRankerName,
} from '../src/lib/defaultSeverityRankers.js';
import { serializeSeverityRanker } from '../src/lib/serialize.js';
import { validateSeverityRanker } from '../src/lib/validation.js';

// md5 of the bundled ranker content that 021_refresh_default_triage_artifacts.sql
// fingerprints; the seeded bug bounty ranker must stay byte-identical.
const V2_NAME = 'Neutral application security severity v2 (evidence-based CVSS 4.0)';
const BLOCKCHAIN_RANKER_CONTENT_MD5 = 'd0f0c59de551b8e4ebc53b0dd4b85c7a';

function fakeRankerClient(rows = []) {
  const tx = {
    $executeRaw: async () => undefined,
    severityRanker: {
      findFirst: async ({ where }) => rows.find((row) => row.name === where.name) || null,
      create: async ({ data }) => {
        const row = { id: BigInt(rows.length + 1), mode: 'bug_bounty', ...data };
        rows.push(row);
        return row;
      },
    },
  };
  return { rows, client: { $transaction: async (callback) => callback(tx) } };
}

test('ships the conservative bug bounty ranker unchanged and first', () => {
  const [first] = DEFAULT_SEVERITY_RANKERS;
  assert.deepEqual(Object.keys(first), ['name', 'description', 'content']);
  const ranker = validateSeverityRanker(first);
  assert.equal(ranker.name, 'Blockchain security triage');
  assert.equal(ranker.mode, undefined);
  assert.equal(crypto.createHash('md5').update(ranker.content).digest('hex'), BLOCKCHAIN_RANKER_CONTENT_MD5);
  assert.match(ranker.content, /Critical:/);
  assert.match(ranker.content, /false positives last/i);
  assert.equal(isDefaultSeverityRankerName(ranker.name), true);
  const serialized = serializeSeverityRanker(
    { id: 1n, ...ranker },
    { isDefault: isDefaultSeverityRankerName(ranker.name) }
  );
  assert.equal(serialized.isDefault, true);
  assert.equal(serialized.mode, 'bug_bounty');
});

test('ships a neutral application security ranker with generic level definitions', () => {
  assert.equal(DEFAULT_SEVERITY_RANKERS.length, 3);
  const neutral = DEFAULT_SEVERITY_RANKERS[1];
  const ranker = validateSeverityRanker(neutral);
  assert.equal(ranker.name, 'Neutral application security severity');
  assert.equal(ranker.mode, 'neutral');
  assert.equal(isDefaultSeverityRankerName(ranker.name), true);
  for (const level of ['Critical:', 'High:', 'Medium:', 'Low:', 'Informational:']) {
    assert.match(ranker.content, new RegExp(`^- ${level}`, 'm'), `${level} must be defined`);
  }
  for (const findingClass of ['vulnerability', 'missing control', 'insecure configuration', 'vulnerable component']) {
    assert.match(ranker.content, new RegExp(findingClass, 'i'), `${findingClass} must be covered`);
  }
  assert.match(ranker.content, /CSRF/);
  assert.match(ranker.content, /brute-force/);
  assert.match(ranker.content, /security headers/);
  assert.match(ranker.content, /never make a finding Informational/);
  assert.match(ranker.content, /When two levels fit, choose the lower one/);
  assert.match(ranker.content, /defence-in-depth gap that needs another flaw/);
  assert.match(ranker.content, /false positives last/i);
  assert.doesNotMatch(ranker.content, /bounty|reward|payout|payable/i);
  const serialized = serializeSeverityRanker({ id: 2n, ...ranker }, { isDefault: true });
  assert.equal(serialized.mode, 'neutral');
});

test('default severity ranker installation is idempotent and persists the mode', async () => {
  const { rows, client } = fakeRankerClient();

  assert.deepEqual(await ensureDefaultSeverityRankers(client), [
    'Blockchain security triage',
    'Neutral application security severity',
    V2_NAME,
  ]);
  assert.deepEqual(await ensureDefaultSeverityRankers(client), []);
  assert.equal(rows.length, 3);
  assert.deepEqual(
    rows.map((row) => [row.name, row.mode, row.scoring ?? 'definitions']),
    [
      ['Blockchain security triage', 'bug_bounty', 'definitions'],
      ['Neutral application security severity', 'neutral', 'definitions'],
      [V2_NAME, 'neutral', 'cvss4_evidence'],
    ]
  );
});

test('existing deployments receive the neutral ranker without touching their rankers', async () => {
  const customized = {
    id: 1n,
    name: 'Blockchain security triage',
    description: 'Operator edited',
    content: 'Operator rules',
    mode: 'bug_bounty',
  };
  const { rows, client } = fakeRankerClient([customized]);

  assert.deepEqual(await ensureDefaultSeverityRankers(client), ['Neutral application security severity', V2_NAME]);
  assert.equal(rows.length, 3);
  assert.equal(rows[0], customized);
  assert.equal(rows[0].content, 'Operator rules');
  assert.equal(rows[1].mode, 'neutral');
});

test('a deployment with the version 1 neutral ranker receives version 2 and keeps version 1 untouched', async () => {
  const v1 = { ...DEFAULT_SEVERITY_RANKERS[1], id: 2n, content: 'Operator edited v1' };
  const { rows, client } = fakeRankerClient([{ ...DEFAULT_SEVERITY_RANKERS[0], id: 1n }, v1]);
  assert.deepEqual(await ensureDefaultSeverityRankers(client), [V2_NAME]);
  assert.equal(rows[1], v1);
  assert.equal(rows[1].content, 'Operator edited v1');
  assert.equal(rows[2].scoring, 'cvss4_evidence');
});

test('ships the evidence-based CVSS 4.0 ranker as a separate version', () => {
  const v2 = DEFAULT_SEVERITY_RANKERS[2];
  const ranker = validateSeverityRanker(v2);
  assert.equal(ranker.name, V2_NAME);
  assert.equal(ranker.mode, 'neutral');
  assert.equal(ranker.scoring, 'cvss4_evidence');
  assert.equal(isDefaultSeverityRankerName(V2_NAME), true);
  assert.match(ranker.content, /CVSS 4\.0 base metrics/);
  assert.match(ranker.content, /never exceeds the attack it enables/);
  assert.match(ranker.content, /unknown when none is given/);
  assert.doesNotMatch(ranker.content, /bounty|reward|payout|payable/i);
  const serialized = serializeSeverityRanker({ id: 3n, ...ranker }, { isDefault: true });
  assert.equal(serialized.scoring, 'cvss4_evidence');
  assert.equal(serializeSeverityRanker({ id: 4n, name: 'x', content: 'y' }).scoring, 'definitions');
  assert.throws(
    () => validateSeverityRanker({ name: 'x', content: 'y', scoring: 'cvss3' }),
    (error) => error.errors.some((item) => item.field === 'scoring')
  );
});
