import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { readConcurrencyStatus } from '../src/lib/concurrencyStatus.js';

async function statusFile(t, contents) {
  const directory = await mkdtemp(join(tmpdir(), 'open-kritt-concurrency-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const statusPath = join(directory, 'concurrency-status.json');
  if (contents !== undefined) await writeFile(statusPath, contents);
  return statusPath;
}

test('concurrency status reports a missing file as not reported', async (t) => {
  const statusPath = await statusFile(t);
  assert.deepEqual(await readConcurrencyStatus({ statusPath }), {
    available: false,
    reason: 'not_reported',
  });
});

test('concurrency status returns the engine payload with its age', async (t) => {
  const timestamp = '2026-01-01T00:00:00+00:00';
  const statusPath = await statusFile(t, JSON.stringify({ timestamp, pools: { runners: { target: 4, running: 3 } } }));
  const fresh = await readConcurrencyStatus({ statusPath, now: Date.parse(timestamp) + 30_000 });
  assert.equal(fresh.available, true);
  assert.equal(fresh.stale, false);
  assert.equal(fresh.ageSeconds, 30);
  assert.equal(fresh.status.pools.runners.target, 4);
  const old = await readConcurrencyStatus({ statusPath, now: Date.parse(timestamp) + 3_600_000 });
  assert.equal(old.stale, true);
});

test('concurrency status treats malformed files as unreadable', async (t) => {
  for (const contents of ['{not json', '[]']) {
    const statusPath = await statusFile(t, contents);
    assert.deepEqual(await readConcurrencyStatus({ statusPath }), {
      available: false,
      reason: 'unreadable',
    });
  }
});
