import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { readConcurrencyStatus } from '../src/lib/concurrencyStatus.js';
import {
  REDACTED_VALUE,
  isSensitiveKey,
  loadOperationsNames,
  referencedIds,
  sanitizeOperationsStatus,
  staleAfterSeconds,
} from '../src/lib/operationsStatus.js';

const ENGINE_STATUS = {
  timestamp: '2026-01-01T00:00:00+00:00',
  interval_seconds: 10,
  mode: 'adaptive',
  pools: {
    runners: {
      target: 6,
      maximum: 8,
      running: 6,
      waiting: 2,
      reasons: ['cpu 80% >= 75%', 'database connections 85/100'],
    },
  },
  provider_accounts: {
    limit_per_account: 4,
    waiting: 3,
    accounts_in_use: 1,
    by_provider: { claude: { active: 4, waiting: 3, account_home: '/data/claude-homes/a', account_email: 'x@y.io' } },
    homes: ['/data/claude-homes/a'],
  },
  bottleneck: {
    code: 'provider_account_limit',
    summary: 'Per-account provider limit reached',
    limit: { name: 'ENGINE_WORKERS_PER_ACCOUNT', value: 4 },
  },
  estimates: {
    scans: { 7: { basis: '10 jobs remaining ÷ 2.00 jobs/min over the last 10 min', eta_seconds: 300 } },
    assessments: { 3: { eta_seconds: null, unknown_reason: 'later stages are planned when this stage finishes' } },
  },
  queue: { error: 'could not open /var/lib/open-kritt/engine/db.sock' },
  history: [{ timestamp: '2026-01-01T00:00:00+00:00', running: 6 }],
  // Unknown sections are dropped entirely.
  data_dir: '/var/lib/open-kritt',
  accounts: [{ email: 'ops@example.com', token: 'sk-abcdefghijklmnop' }],
};

test('sanitizer keeps known sections and drops identities, credentials and paths', () => {
  const clean = sanitizeOperationsStatus(ENGINE_STATUS);
  assert.deepEqual(Object.keys(clean).sort(), [
    'bottleneck',
    'estimates',
    'history',
    'interval_seconds',
    'mode',
    'pools',
    'provider_accounts',
    'queue',
    'timestamp',
  ]);
  assert.deepEqual(clean.provider_accounts.by_provider, { claude: { active: 4, waiting: 3 } });
  assert.equal(clean.provider_accounts.homes, undefined);
  assert.equal(clean.queue.error, REDACTED_VALUE);
  assert.deepEqual(clean.pools.runners.reasons, ['cpu 80% >= 75%', 'database connections 85/100']);
  assert.equal(clean.estimates.scans['7'].basis, '10 jobs remaining ÷ 2.00 jobs/min over the last 10 min');
  assert.deepEqual(clean.bottleneck.limit, { name: 'ENGINE_WORKERS_PER_ACCOUNT', value: 4 });
  const text = JSON.stringify(clean);
  for (const leaked of ['@', '/var/lib', '/data/', 'sk-', 'claude-homes']) assert.ok(!text.includes(leaked), leaked);
});

test('sensitive keys and strings are recognised', () => {
  for (const key of [
    'email',
    'accountEmail',
    'account_id',
    'codex_source_home',
    'apiKey',
    'api_key',
    'data_dir',
    'disk_path',
    'token',
  ]) {
    assert.equal(isSensitiveKey(key), true, key);
  }
  for (const key of [
    'accounts_in_use',
    'accounts_at_limit',
    'limit_per_account',
    'host',
    'disk_free_bytes',
    'name',
    'stage',
  ]) {
    assert.equal(isSensitiveKey(key), false, key);
  }
  const clean = sanitizeOperationsStatus({
    bottleneck: {
      detail: 'see C:\\Users\\ops\\engine.log',
      summary: 'token ghp_abcdefghijklmnopqrstuvwxyz0123',
      code: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature',
    },
    limits: { nested: [{ deep: '~/.claude/credentials.json' }], worker_count: 8, bad: Number.NaN },
  });
  assert.equal(clean.bottleneck.detail, REDACTED_VALUE);
  assert.equal(clean.bottleneck.summary, REDACTED_VALUE);
  assert.equal(clean.bottleneck.code, REDACTED_VALUE);
  assert.equal(clean.limits.nested[0].deep, REDACTED_VALUE);
  assert.equal(clean.limits.worker_count, 8);
  assert.equal(clean.limits.bad, null);
  assert.deepEqual(sanitizeOperationsStatus(null), {});
  assert.deepEqual(sanitizeOperationsStatus([1]), {});
});

test('disk activity, I/O stall averages and the per-report bottleneck pass through', () => {
  const disk = {
    available: true,
    device: 'nvme1n1',
    seconds: 60,
    reason: null,
    read_ops_per_second: 12.5,
    write_ops_per_second: 2900,
    read_mb_per_second: 0.4,
    write_mb_per_second: 118.25,
  };
  const point = {
    timestamp: '2026-01-01T00:00:00+00:00',
    io_pressure: 4,
    io_pressure_avg60: 23.5,
    disk_write_ops_per_second: 2900,
    disk_write_mb_per_second: 118.25,
    bottleneck: 'disk_io',
  };
  const clean = sanitizeOperationsStatus({
    host: { io_pressure: 4, io_pressure_avg60: 23.5, io_pressure_avg300: 28.1, disk_activity: disk },
    limits: { disk_provisioned_iops: 3000, disk_provisioned_throughput_mb: null },
    bottleneck: { code: 'disk_io', detail: 'io stall 28.0% (lowering the runners target)' },
    history: [point],
  });
  assert.deepEqual(clean.host.disk_activity, disk);
  assert.equal(clean.host.io_pressure_avg300, 28.1);
  assert.deepEqual(clean.limits, { disk_provisioned_iops: 3000, disk_provisioned_throughput_mb: null });
  assert.deepEqual(clean.history, [point]);
  assert.equal(clean.bottleneck.detail, 'io stall 28.0% (lowering the runners target)');
  const unavailable = sanitizeOperationsStatus({
    host: {
      disk_activity: { available: false, reason: "the data directory's disk was not found in the disk statistics" },
    },
  });
  assert.equal(unavailable.host.disk_activity.reason, "the data directory's disk was not found in the disk statistics");
});

test('stale threshold follows the engine interval', () => {
  assert.equal(staleAfterSeconds({}), 600);
  assert.equal(staleAfterSeconds({ interval_seconds: 0 }), 600);
  assert.equal(staleAfterSeconds({ interval_seconds: 5 }), 30);
  assert.equal(staleAfterSeconds({ interval_seconds: 60 }), 190);
});

test('the status endpoint reader returns sanitized status and an interval-based stale flag', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'open-kritt-operations-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const statusPath = join(directory, 'concurrency-status.json');
  await writeFile(statusPath, JSON.stringify(ENGINE_STATUS));
  const reportedAt = Date.parse(ENGINE_STATUS.timestamp);
  const fresh = await readConcurrencyStatus({ statusPath, now: reportedAt + 20_000 });
  assert.equal(fresh.stale, false);
  assert.equal(fresh.staleAfterSeconds, 40);
  assert.equal(fresh.status.data_dir, undefined);
  assert.ok(!JSON.stringify(fresh).includes('@'));
  const late = await readConcurrencyStatus({ statusPath, now: reportedAt + 41_000 });
  assert.equal(late.stale, true);
});

test('names are loaded for referenced scans and assessments without leaking paths', async () => {
  const status = sanitizeOperationsStatus({
    ...ENGINE_STATUS,
    engine_running_units: { scans: { 9: 2 }, assessments: { 3: 1 } },
    progress: { active_scans: { 7: 'running', 9: 'post_processing', bogus: 'x' } },
  });
  assert.deepEqual(referencedIds(status), { scans: ['7', '9'], assessments: ['3'] });
  const requested = {};
  const names = await loadOperationsNames(status, {
    async scans(ids) {
      requested.scans = ids;
      return [
        {
          id: 7n,
          repoFull: 'https://x-access:secret@github.com/acme/api.git',
          repoKind: 'remote',
          workflowName: 'Deep',
          status: 'running',
        },
        {
          id: 9n,
          repoFull: '/home/ops/checkouts/app',
          repoKind: 'local',
          workflowName: null,
          status: 'post_processing',
        },
      ];
    },
    async assessments(ids) {
      requested.assessments = ids;
      return [{ id: 3n, name: 'Q4 review', stage: 'validation', status: 'running' }];
    },
  });
  assert.deepEqual(requested, { scans: ['7', '9'], assessments: ['3'] });
  assert.deepEqual(names.scans['7'], { name: 'acme/api', workflowName: 'Deep', status: 'running' });
  assert.equal(names.scans['9'].name, REDACTED_VALUE);
  assert.deepEqual(names.assessments['3'], { name: 'Q4 review', stage: 'validation', status: 'running' });

  const failing = await loadOperationsNames(status, {
    scans: async () => {
      throw new Error('database down');
    },
  });
  assert.deepEqual(failing, { scans: {}, assessments: {} });
});
