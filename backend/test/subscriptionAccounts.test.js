import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';

import { readDisabledHomes, setAccountEnabled } from '../src/lib/accountEnablement.js';
import { buildAccountsOverview, fetchExecutorProvider } from '../src/lib/accounts.js';
import {
  GENERATION_MODEL_PROVIDERS,
  HARNESS_THINKING_EFFORTS,
  MODEL_PROVIDERS,
  MODEL_PROVIDER_HARNESSES,
} from '../src/lib/constants.js';
import { parseEnvironmentText } from '../src/lib/environmentFile.js';
import { providerCredentialStatuses, validateProviderCredential } from '../src/lib/providerCredentials.js';
import {
  SubscriptionLoginManager,
  combineLoginManagers,
  hasLoginMaterial,
  listSubscriptionProvider,
  parseSubscriptionLoginInstructions,
  subscriptionLoginCommand,
} from '../src/lib/subscriptionAccounts.js';
import { validateGeneration } from '../src/lib/validation.js';

const GOOGLE_URL = 'https://accounts.google.com/o/oauth2/v2/auth?client_id=fake&redirect_uri=https%3A%2F%2Fcodeassist';
const CURSOR_URL = 'https://cursor.com/loginDeepControl?challenge=fake&uuid=fake&mode=login';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'open-kritt-subscription-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const runtimeConfigPath = join(root, 'engine-runtime.env');
  await writeFile(runtimeConfigPath, 'KEEP=value\n');
  const definitions = {};
  for (const [provider, label, shortLabel] of [
    ['gemini', 'Google (Gemini CLI)', 'Google'],
    ['cursor', 'Cursor', 'Cursor'],
  ]) {
    const { SUBSCRIPTION_PROVIDERS } = await import('../src/lib/subscriptionAccounts.js');
    definitions[provider] = {
      ...SUBSCRIPTION_PROVIDERS[provider],
      label,
      shortLabel,
      accountsRoot: join(root, `${provider}-accounts`),
      runtimeAccountsRoot: `/${provider}-accounts`,
    };
  }
  return { root, runtimeConfigPath, definitions };
}

/** A stand-in for the official CLIs: prints what they print and saves a fake login on cue. */
function fakeSpawn({ onStart, onInput } = {}) {
  const calls = [];
  const spawnProcess = (command, args, options) => {
    const child = new EventEmitter();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.stdin = new PassThrough();
    child.exitCode = null;
    child.kill = () => {
      if (child.exitCode !== null) return;
      child.exitCode = 143;
      setImmediate(() => child.emit('close', 143));
    };
    child.exit = (code) => {
      child.exitCode = code;
      child.emit('close', code);
    };
    let input = '';
    child.stdin.on('data', (chunk) => {
      input += String(chunk);
      onInput?.(child, options, input);
    });
    calls.push({ command, args, options, child, input: () => input });
    setImmediate(() => onStart?.(child, options));
    return child;
  };
  return { spawnProcess, calls };
}

async function waitFor(check, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = await check();
    if (value) return value;
    await delay(10);
  }
  throw new Error('condition not reached');
}

async function writeGeminiLogin(home, email = 'person@example.com') {
  await mkdir(join(home, '.gemini'), { recursive: true });
  await writeFile(
    join(home, '.gemini/oauth_creds.json'),
    JSON.stringify({ access_token: 'secret-access', refresh_token: 'secret-refresh', expiry_date: 1 })
  );
  await writeFile(join(home, '.gemini/google_accounts.json'), JSON.stringify({ active: email, old: [] }));
}

test('Gemini login runs headless under a terminal, takes the Google code and saves a new account', async (t) => {
  const { runtimeConfigPath, definitions } = await fixture(t);
  const { spawnProcess, calls } = fakeSpawn({
    onStart: (child) => {
      child.stdout.write(
        `\u001b[1mPlease visit the following URL to authorize the application:\u001b[0m\r\n\r\n${GOOGLE_URL}\r\n\r\nEnter the authorization code: `
      );
    },
    onInput: (child, options, input) => {
      if (input === 'google-code\r') void writeGeminiLogin(options.cwd);
    },
  });
  const manager = new SubscriptionLoginManager({ spawnProcess, definitions, runtimeConfigPath, pollMs: 10 });

  const started = await manager.start('gemini');
  assert.equal(started.provider, 'gemini');
  const waiting = await waitFor(() => {
    const session = manager.get(started.id);
    return session.status === 'waiting' && session;
  });
  assert.equal(waiting.authorizationUrl, GOOGLE_URL);
  assert.equal(waiting.requiresInput, true);

  const [{ command, args, options }] = calls;
  assert.equal(command, 'script');
  assert.ok(args.at(1).endsWith('exec gemini'));
  assert.equal(options.env.NO_BROWSER, 'true');
  assert.equal(options.env.HOME, options.cwd);
  assert.match(options.cwd, /\.login-/);
  for (const key of ['GEMINI_API_KEY', 'GOOGLE_API_KEY', 'CURSOR_API_KEY', 'OPENROUTER_API_KEY', 'ANTHROPIC_API_KEY']) {
    assert.equal(Object.hasOwn(options.env, key), false);
  }
  const loginSettings = JSON.parse(await readFile(join(options.cwd, '.gemini/settings.json'), 'utf8'));
  assert.equal(loginSettings.security.auth.selectedType, 'oauth-personal');
  assert.equal(loginSettings.telemetry.enabled, false);

  assert.throws(() => manager.submit(started.id, 'two\nlines'), /single-line/);
  const submitted = manager.submit(started.id, ' google-code ');
  assert.equal(submitted.requiresInput, false);

  const completed = await waitFor(() => {
    const session = manager.get(started.id);
    return session.status === 'completed' && session;
  });
  assert.equal(completed.message, 'Google login saved.');
  assert.equal(JSON.stringify(completed).includes('secret'), false);

  const homes = parseEnvironmentText(await readFile(runtimeConfigPath, 'utf8'));
  assert.equal(homes.KEEP, 'value');
  assert.match(homes.ENGINE_GEMINI_HOME, /^\/gemini-accounts\/account-[0-9]{14}-[0-9a-f]{8}$/);
  const folders = await readdir(definitions.gemini.accountsRoot);
  assert.deepEqual(folders, [homes.ENGINE_GEMINI_HOME.split('/').at(-1)]);

  const listing = listSubscriptionProvider('gemini', { runtimeConfigPath, definitions });
  assert.equal(listing.accounts.length, 1);
  assert.equal(listing.accounts[0].email, 'person@example.com');
  assert.equal(listing.accounts[0].statusKind, 'available');
  assert.equal(listing.accounts[0].path, homes.ENGINE_GEMINI_HOME);
  assert.equal(JSON.stringify(listing).includes('secret-'), false);
});

test('a canceled or failed login never leaves a folder or a configured home behind', async (t) => {
  const { runtimeConfigPath, definitions } = await fixture(t);
  const { spawnProcess } = fakeSpawn({
    onStart: (child) =>
      child.stdout.write(`Please visit the following URL:\n${GOOGLE_URL}\nEnter the authorization code: `),
  });
  const manager = new SubscriptionLoginManager({ spawnProcess, definitions, runtimeConfigPath, pollMs: 10 });
  const started = await manager.start('gemini');
  await waitFor(() => manager.get(started.id).status === 'waiting');
  manager.cancel(started.id);
  await waitFor(async () => (await readdir(definitions.gemini.accountsRoot)).length === 0);
  assert.equal(manager.get(started.id).status, 'canceled');

  const failing = fakeSpawn({ onStart: (child) => child.exit(41) });
  const second = new SubscriptionLoginManager({
    spawnProcess: failing.spawnProcess,
    definitions,
    runtimeConfigPath,
    pollMs: 10,
  });
  const failed = await second.start('gemini');
  await waitFor(() => second.get(failed.id).status === 'failed');
  assert.deepEqual(await readdir(definitions.gemini.accountsRoot), []);
  assert.equal(parseEnvironmentText(await readFile(runtimeConfigPath, 'utf8')).ENGINE_GEMINI_HOME, undefined);
});

test('Cursor login shows the sign-in link, never takes input and saves on a clean exit', async (t) => {
  const { runtimeConfigPath, definitions } = await fixture(t);
  const { spawnProcess, calls } = fakeSpawn({
    onStart: (child, options) => {
      child.stdout.write(`Open the following link to log in:\n${CURSOR_URL}\n`);
      setTimeout(async () => {
        await mkdir(join(options.cwd, '.config/cursor'), { recursive: true });
        await writeFile(join(options.cwd, '.config/cursor/auth.json'), JSON.stringify({ accessToken: 'secret-x' }));
        child.exit(0);
      }, 30);
    },
  });
  const manager = new SubscriptionLoginManager({ spawnProcess, definitions, runtimeConfigPath, pollMs: 10 });
  const started = await manager.start('cursor');
  const waiting = await waitFor(() => {
    const session = manager.get(started.id);
    return session.authorizationUrl && session;
  });
  assert.equal(waiting.authorizationUrl, CURSOR_URL);
  assert.equal(waiting.requiresInput, false);
  assert.throws(() => manager.submit(started.id, 'anything'), /does not take a code/);
  assert.deepEqual(calls[0].args, ['login']);
  assert.equal(calls[0].options.env.NO_OPEN_BROWSER, '1');

  await waitFor(() => manager.get(started.id).status === 'completed');
  const homes = parseEnvironmentText(await readFile(runtimeConfigPath, 'utf8'));
  assert.match(homes.ENGINE_CURSOR_HOME, /^\/cursor-accounts\/account-/);
  const folder = join(definitions.cursor.accountsRoot, homes.ENGINE_CURSOR_HOME.split('/').at(-1));
  assert.equal(hasLoginMaterial('cursor', folder), true);
});

test('Cursor exiting cleanly without a known credential file fails with the setting to fix', async (t) => {
  const { runtimeConfigPath, definitions } = await fixture(t);
  const { spawnProcess } = fakeSpawn({
    onStart: async (child, options) => {
      await mkdir(join(options.cwd, '.somewhere-else'), { recursive: true });
      await writeFile(join(options.cwd, '.somewhere-else/token'), 'secret');
      child.exit(0);
    },
  });
  const manager = new SubscriptionLoginManager({ spawnProcess, definitions, runtimeConfigPath, pollMs: 10 });
  const started = await manager.start('cursor');
  const failed = await waitFor(() => {
    const session = manager.get(started.id);
    return session.status === 'failed' && session;
  });
  assert.match(failed.message, /OPEN_KRITT_CURSOR_CREDENTIAL_FILES/);
  assert.deepEqual(await readdir(definitions.cursor.accountsRoot), []);
});

test('re-login replaces only the credential files of an existing account', async (t) => {
  const { runtimeConfigPath, definitions } = await fixture(t);
  const folder = 'account-existing';
  const directory = join(definitions.gemini.accountsRoot, folder);
  await writeGeminiLogin(directory, 'old@example.com');
  await writeFile(join(directory, 'keep.txt'), 'kept');
  await writeFile(runtimeConfigPath, `ENGINE_GEMINI_HOME=/gemini-accounts/${folder}\n`);
  const { spawnProcess } = fakeSpawn({
    onStart: async (child, options) => {
      child.stdout.write(`${GOOGLE_URL}\nEnter the authorization code: `);
      await writeGeminiLogin(options.cwd, 'new@example.com');
    },
  });
  const manager = new SubscriptionLoginManager({ spawnProcess, definitions, runtimeConfigPath, pollMs: 10 });
  const started = await manager.start('gemini', folder);
  await waitFor(() => manager.get(started.id).status === 'completed');

  const accounts = JSON.parse(await readFile(join(directory, '.gemini/google_accounts.json'), 'utf8'));
  assert.equal(accounts.active, 'new@example.com');
  assert.equal(await readFile(join(directory, 'keep.txt'), 'utf8'), 'kept');
  assert.equal((await stat(join(directory, '.gemini/oauth_creds.json'))).mode & 0o777, 0o600);
  assert.equal(
    parseEnvironmentText(await readFile(runtimeConfigPath, 'utf8')).ENGINE_GEMINI_HOME,
    `/gemini-accounts/${folder}`
  );
  await assert.rejects(manager.start('gemini', '../escape'), /not found/);
  await assert.rejects(manager.start('gemini', 'account-missing'), /not found/);
});

test('subscription accounts can be switched off, back on and removed', async (t) => {
  const { runtimeConfigPath, definitions } = await fixture(t);
  await writeGeminiLogin(join(definitions.gemini.accountsRoot, 'account-a'));
  await writeGeminiLogin(join(definitions.gemini.accountsRoot, 'account-b'));
  await writeFile(runtimeConfigPath, 'ENGINE_GEMINI_HOME=/gemini-accounts/account-a,/gemini-accounts/account-b\n');

  await setAccountEnabled('gemini', '/gemini-accounts/account-a', false, { runtimeConfigPath });
  assert.deepEqual([...readDisabledHomes({ runtimeConfigPath }).gemini], ['/gemini-accounts/account-a']);
  await setAccountEnabled('gemini', '/gemini-accounts/account-a', true, { runtimeConfigPath });
  assert.deepEqual([...readDisabledHomes({ runtimeConfigPath }).gemini], []);
  await setAccountEnabled('gemini', '/gemini-accounts/account-a', false, { runtimeConfigPath });
  await assert.rejects(
    setAccountEnabled('gemini', '/gemini-accounts/not-listed', false, { runtimeConfigPath }),
    /Account not found/
  );
  await assert.rejects(
    setAccountEnabled('cursor', '/gemini-accounts/account-a', false, { runtimeConfigPath }),
    /Account not found/
  );

  const manager = new SubscriptionLoginManager({
    definitions,
    runtimeConfigPath,
    spawnProcess: fakeSpawn().spawnProcess,
  });
  await manager.removeAccount('gemini', 'account-a');
  const values = parseEnvironmentText(await readFile(runtimeConfigPath, 'utf8'));
  assert.equal(values.ENGINE_GEMINI_HOME, '/gemini-accounts/account-b');
  assert.equal(values.ENGINE_GEMINI_DISABLED_HOMES, undefined);
  assert.deepEqual(await readdir(definitions.gemini.accountsRoot), ['account-b']);
  await assert.rejects(manager.removeAccount('gemini', '..'), /not found/);
});

test('listing shows signed-out accounts and the overview carries enablement and engine state', async (t) => {
  const { runtimeConfigPath, definitions } = await fixture(t);
  await mkdir(join(definitions.gemini.accountsRoot, 'account-out/.gemini'), { recursive: true });
  await writeFile(
    join(definitions.gemini.accountsRoot, 'account-out/.gemini/oauth_creds.json'),
    '{"access_token":"x"}'
  );
  await writeFile(
    runtimeConfigPath,
    'ENGINE_GEMINI_HOME=/gemini-accounts/account-out,/elsewhere/account-x\nENGINE_GEMINI_DISABLED_HOMES=/gemini-accounts/account-out\n'
  );
  const provider = await fetchExecutorProvider('gemini', { subscriptionOptions: { runtimeConfigPath, definitions } });
  assert.equal(provider.accounts.length, 1, 'homes outside the accounts folder are not listed');
  assert.equal(provider.accounts[0].statusKind, 'expired');
  assert.equal(provider.accounts[0].active, false);

  const statuses = providerCredentialStatuses({ env: {}, credentialsPath: join(runtimeConfigPath, 'none') });
  const overview = buildAccountsOverview(
    statuses,
    { providers: [provider] },
    {
      disabledHomes: readDisabledHomes({ runtimeConfigPath }),
      engineStatus: { accounts: new Map([['gemini:/gemini-accounts/account-out', { state: 'exhausted' }]]) },
    }
  );
  const gemini = overview.providers.find((item) => item.id === 'gemini');
  assert.equal(gemini.management, 'login');
  assert.equal(gemini.accounts[0].enabled, false);
  assert.deepEqual(gemini.accounts[0].engine, { state: 'exhausted' });
  assert.ok(overview.providers.some((item) => item.id === 'cursor'));
});

test('subscription providers never take an API key and keep generation on tool-free providers', () => {
  assert.equal(validateProviderCredential('gemini', 'AIza-key').field, 'provider');
  assert.equal(validateProviderCredential('cursor', 'key').field, 'provider');
  assert.ok(MODEL_PROVIDERS.includes('gemini') && MODEL_PROVIDERS.includes('cursor'));
  assert.deepEqual(MODEL_PROVIDER_HARNESSES.gemini, ['gemini-cli']);
  assert.deepEqual(MODEL_PROVIDER_HARNESSES.cursor, ['cursor']);
  assert.deepEqual(HARNESS_THINKING_EFFORTS['gemini-cli'], ['default']);
  assert.equal(GENERATION_MODEL_PROVIDERS.includes('gemini'), false);
  assert.throws(
    () =>
      validateGeneration({
        kind: 'workflow',
        request: 'make a workflow',
        model_provider: 'gemini',
        harness: 'gemini-cli',
        thinking_effort: 'default',
        model: 'auto',
      }),
    (error) => error.errors.some((item) => item.field === 'model_provider')
  );
});

test('login output parsing finds only the provider sign-in links', () => {
  assert.equal(
    parseSubscriptionLoginInstructions('gemini', `see https://evil.example/x ${GOOGLE_URL}`).authorizationUrl,
    GOOGLE_URL
  );
  assert.equal(parseSubscriptionLoginInstructions('gemini', 'https://evil.example/x').authorizationUrl, null);
  assert.equal(parseSubscriptionLoginInstructions('cursor', `(${CURSOR_URL}).`).authorizationUrl, CURSOR_URL);
  assert.equal(parseSubscriptionLoginInstructions('cursor', 'https://cursor.evil.example/x').authorizationUrl, null);
  const command = subscriptionLoginCommand('cursor', '/tmp/home');
  assert.equal(command.env.HOME, '/tmp/home');
  assert.equal(Object.hasOwn(command.env, 'CURSOR_API_KEY'), false);
});

test('the combined login manager routes Google and Cursor to the subscription manager only', async () => {
  const seen = [];
  const primary = {
    start: async (provider) => seen.push(['primary', provider]),
    get: (id) => seen.push(['primary-get', id]),
    submit: () => null,
    cancel: () => null,
    removeAccount: async (provider) => seen.push(['primary-remove', provider]),
    startWeeklyUsage: async () => seen.push(['weekly']),
  };
  const subscription = {
    has: (id) => id === 'sub-session',
    start: async (provider) => seen.push(['subscription', provider]),
    get: (id) => seen.push(['subscription-get', id]),
    submit: () => null,
    cancel: () => null,
    removeAccount: async (provider) => seen.push(['subscription-remove', provider]),
  };
  const manager = combineLoginManagers(primary, subscription);
  await manager.start('codex');
  await manager.start('gemini');
  await manager.start('cursor');
  manager.get('sub-session');
  manager.get('other');
  await manager.removeAccount('claude', 'account-1');
  await manager.removeAccount('cursor', 'account-1');
  assert.deepEqual(seen, [
    ['primary', 'codex'],
    ['subscription', 'gemini'],
    ['subscription', 'cursor'],
    ['subscription-get', 'sub-session'],
    ['primary-get', 'other'],
    ['primary-remove', 'claude'],
    ['subscription-remove', 'cursor'],
  ]);
});
