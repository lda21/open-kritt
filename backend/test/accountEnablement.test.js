import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import express from 'express';

import {
  accountIsEnabled,
  readDisabledHomes,
  readEngineAccountStatus,
  setAccountEnabled,
} from '../src/lib/accountEnablement.js';
import { buildAccountsOverview, readAccountState } from '../src/lib/accounts.js';
import { parseEnvironmentText } from '../src/lib/environmentFile.js';
import { createAccountsRouter } from '../src/routes/accounts.js';

async function tempRuntime(t, text) {
  const directory = await mkdtemp(join(tmpdir(), 'account-enablement-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const runtimeConfigPath = join(directory, 'engine-runtime.env');
  await writeFile(runtimeConfigPath, text, 'utf8');
  return { directory, runtimeConfigPath };
}

async function sendJson(router, method, path, body) {
  const app = express();
  app.use(express.json());
  app.use(router);
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  try {
    const response = await fetch(`http://127.0.0.1:${port}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  } finally {
    await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
}

test('disabling a login persists it in the live engine config and enabling removes it again', async (t) => {
  const { runtimeConfigPath } = await tempRuntime(
    t,
    'ENGINE_CODEX_HOME=/root/.codex,/codex-accounts/second/.codex\nENGINE_RETRY_COUNT=2\n'
  );

  await setAccountEnabled('codex', '/codex-accounts/second/.codex', false, { runtimeConfigPath });
  let values = parseEnvironmentText(await readFile(runtimeConfigPath, 'utf8'));
  assert.equal(values.ENGINE_CODEX_DISABLED_HOMES, '/codex-accounts/second/.codex');
  assert.equal(values.ENGINE_CODEX_HOME, '/root/.codex,/codex-accounts/second/.codex', 'the login stays configured');
  assert.equal(values.ENGINE_RETRY_COUNT, '2');

  await setAccountEnabled('codex', '/root/.codex/', false, { runtimeConfigPath });
  values = parseEnvironmentText(await readFile(runtimeConfigPath, 'utf8'));
  assert.equal(values.ENGINE_CODEX_DISABLED_HOMES, '/codex-accounts/second/.codex,/root/.codex');

  await setAccountEnabled('codex', '/codex-accounts/second/.codex', true, { runtimeConfigPath });
  await setAccountEnabled('codex', '/root/.codex', true, { runtimeConfigPath });
  values = parseEnvironmentText(await readFile(runtimeConfigPath, 'utf8'));
  assert.equal(Object.hasOwn(values, 'ENGINE_CODEX_DISABLED_HOMES'), false);
});

test('only configured logins can be listed, so the switch cannot name an arbitrary path', async (t) => {
  const { runtimeConfigPath } = await tempRuntime(t, 'ENGINE_CLAUDE_HOME=/root/.claude\n');
  const before = await readFile(runtimeConfigPath, 'utf8');

  for (const [provider, path] of [
    ['claude', '/etc/passwd'],
    ['claude', '/root/.claude,/etc'],
    ['codex', '/root/.claude'],
    ['openrouter', 'OPENROUTER_API_KEY'],
  ]) {
    await assert.rejects(
      setAccountEnabled(provider, path, false, { runtimeConfigPath }),
      (error) => error.statusCode === 404
    );
  }
  await assert.rejects(
    setAccountEnabled('claude', '/root/.claude', 'no', { runtimeConfigPath }),
    (error) => error.statusCode === 422
  );
  assert.equal(await readFile(runtimeConfigPath, 'utf8'), before);
});

test('the engine reads both the written list and a JSON list', async (t) => {
  const { runtimeConfigPath } = await tempRuntime(
    t,
    'ENGINE_CODEX_DISABLED_HOMES=\'["/codex-accounts/a"]\'\nENGINE_CLAUDE_DISABLED_HOMES=/root/.claude\n'
  );
  const disabled = readDisabledHomes({ runtimeConfigPath });
  assert.equal(accountIsEnabled('codex', '/codex-accounts/a/.codex', disabled), false, 'account folder covers .codex');
  assert.equal(accountIsEnabled('codex', '/root/.codex', disabled), true);
  assert.equal(accountIsEnabled('claude', '/root/.claude', disabled), false);
});

test('PATCH /:provider/enabled switches a login and answers with the refreshed overview', async () => {
  const calls = [];
  const router = createAccountsRouter({
    setEnabled: async (...args) => {
      calls.push(args);
      return {};
    },
    getOverview: async () => ({ providers: [], refreshed: true }),
  });

  const ok = await sendJson(router, 'PATCH', '/codex/enabled', { path: '/root/.codex', enabled: false });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.refreshed, true);
  assert.deepEqual(calls, [['codex', '/root/.codex', false]]);

  const invalid = await sendJson(router, 'PATCH', '/codex/enabled', { path: '/root/.codex', enabled: 'false' });
  assert.equal(invalid.status, 422);
  assert.equal(calls.length, 1);
});

test('PATCH /:provider/enabled reports an unknown login as not found without echoing the path', async (t) => {
  const { runtimeConfigPath } = await tempRuntime(t, 'ENGINE_CODEX_HOME=/root/.codex\n');
  const router = createAccountsRouter({
    setEnabled: (provider, path, enabled) => setAccountEnabled(provider, path, enabled, { runtimeConfigPath }),
    getOverview: async () => ({ providers: [] }),
  });
  const response = await sendJson(router, 'PATCH', '/codex/enabled', { path: '/secret/place', enabled: false });
  assert.equal(response.status, 404);
  assert.equal(JSON.stringify(response.body).includes('/secret/place'), false);
});

test('Accounts list each login with its switch and the engine status, without anything else from the file', async (t) => {
  const { directory, runtimeConfigPath } = await tempRuntime(
    t,
    'ENGINE_CODEX_HOME=/root/.codex,/codex-accounts/b/.codex\nENGINE_CODEX_DISABLED_HOMES=/codex-accounts/b/.codex\n'
  );
  const statusPath = join(directory, 'account-status.json');
  await writeFile(
    statusPath,
    JSON.stringify({
      generatedAt: '2026-12-08T10:00:00Z',
      accounts: [
        {
          provider: 'codex',
          path: '/root/.codex',
          enabled: true,
          state: 'exhausted',
          exhaustedUntil: '2026-12-08T10:15:00Z',
          entitledPrograms: ['daybreak_blue', '<script>'],
          deniedPrograms: ['gpt-6-sol:daybreak_blue'],
          lastErrorClass: 'account_quota_limited',
          lastErrorAt: '2026-12-08T10:00:00Z',
          token: 'must-not-leak',
        },
      ],
    }),
    'utf8'
  );

  const status = readEngineAccountStatus({ statusPath });
  assert.equal(status.accounts.size, 1);

  const overview = buildAccountsOverview(
    [{ id: 'codex', configured: true }],
    {
      providers: [
        {
          kind: 'codex',
          accounts: [
            { id: 'primary', path: '/root/.codex', active: true, statusKind: 'available' },
            { id: 'b', path: '/codex-accounts/b/.codex', active: true, statusKind: 'available' },
          ],
        },
      ],
    },
    readAccountState({ runtimeConfigPath, statusPath })
  );
  const [codex] = overview.providers;
  assert.equal(codex.disabled, 1);
  const [primary, second] = codex.accounts;
  assert.equal(primary.enabled, true);
  assert.equal(second.enabled, false);
  assert.equal(primary.engine.state, 'exhausted');
  assert.equal(primary.engine.exhaustedUntil, '2026-12-08T10:15:00Z');
  assert.deepEqual(primary.engine.entitledPrograms, ['daybreak_blue']);
  assert.equal(primary.engine.lastErrorClass, 'account_quota_limited');
  assert.equal(second.engine, null);
  assert.equal(JSON.stringify(overview).includes('must-not-leak'), false);
});

test('a missing or unreadable engine status leaves the Accounts grid working', () => {
  const status = readEngineAccountStatus({ statusPath: '/nonexistent/account-status.json' });
  assert.equal(status.accounts.size, 0);
});

test('the out-of-usage bottleneck reaches /api/settings/concurrency intact', async () => {
  const { sanitizeOperationsStatus } = await import('../src/lib/operationsStatus.js');
  const status = sanitizeOperationsStatus({
    bottleneck: {
      code: 'no_eligible_account',
      summary: 'Out of usage: waiting for an account with daybreak_blue and available usage',
      limit: 'ENGINE_ACCOUNT_WAIT_MAX_SECONDS',
    },
  });
  assert.equal(status.bottleneck.code, 'no_eligible_account');
  assert.match(status.bottleneck.summary, /^Out of usage: waiting for an account with daybreak_blue/);
});
