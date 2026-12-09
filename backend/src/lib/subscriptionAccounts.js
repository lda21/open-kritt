// Google (Gemini CLI) and Cursor subscription accounts for the Accounts page.
//
// Each login is one folder under the provider's accounts root, used as HOME by
// the official CLI's own sign-in flow; nothing is typed into Open-Kritt but the
// one-time authorization code Google shows. The engine reads the folder list from
// ENGINE_GEMINI_HOME / ENGINE_CURSOR_HOME in its live runtime config and copies
// only the credential files into each job. No token or file content is ever
// returned by these APIs or written to logs.
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { lstatSync, readFileSync, statSync } from 'node:fs';
import { copyFile, chmod, lstat, mkdir, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';

import { mutateEnvironmentFile, parseEnvironmentText } from './environmentFile.js';

// Same terminal clean-up as accountLogins.js (not imported, to keep this module
// free of an import cycle through providerLogins.js).
function stripTerminalFormatting(value) {
  const escape = String.fromCharCode(27);
  const bell = String.fromCharCode(7);
  const operatingSystemCommand = new RegExp(`${escape}\\][^${bell}]*(?:${bell}|${escape}\\\\)`, 'g');
  const controlSequence = new RegExp(`${escape}\\[[0-?]*[ -/]*[@-~]`, 'g');
  return String(value || '')
    .replace(operatingSystemCommand, '')
    .replace(controlSequence, '')
    .replace(/\r/g, '');
}

export const SUBSCRIPTION_PROVIDER_IDS = Object.freeze(['gemini', 'cursor']);
const ENGINE_RUNTIME_CONFIG_PATH =
  process.env.OPEN_KRITT_ENGINE_RUNTIME_CONFIG_PATH || '/engine-data/engine-runtime.env';
const ACCOUNT_ID_PATTERN = /^account-[A-Za-z0-9._-]{1,120}$/;
const SESSION_TIMEOUT_MS = 15 * 60 * 1000;
const MAX_CAPTURED_OUTPUT = 32 * 1024;
const CREDENTIAL_POLL_MS = 1000;
const MAX_CREDENTIAL_BYTES = 1024 * 1024;

const DEFAULT_CURSOR_CREDENTIAL_FILES = ['.config/cursor/auth.json', '.cursor/auth.json', '.cursor/credentials'];

function cursorCredentialFiles(env = process.env) {
  const configured = String(env.OPEN_KRITT_CURSOR_CREDENTIAL_FILES || '')
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item && !item.startsWith('/') && !item.split('/').includes('..'));
  return configured.length ? configured : DEFAULT_CURSOR_CREDENTIAL_FILES;
}

export const SUBSCRIPTION_PROVIDERS = Object.freeze({
  gemini: {
    label: 'Google (Gemini CLI)',
    shortLabel: 'Google',
    homeSetting: 'ENGINE_GEMINI_HOME',
    disabledSetting: 'ENGINE_GEMINI_DISABLED_HOMES',
    accountsRoot: process.env.OPEN_KRITT_GEMINI_ACCOUNTS_DIR || '/provider-homes/gemini-accounts',
    runtimeAccountsRoot: process.env.OPEN_KRITT_GEMINI_RUNTIME_ACCOUNTS_DIR || '/gemini-accounts',
    requiredFiles: () => ['.gemini/oauth_creds.json'],
    credentialFiles: () => ['.gemini/oauth_creds.json', '.gemini/google_accounts.json'],
    anyCredentialFile: false,
  },
  cursor: {
    label: 'Cursor',
    shortLabel: 'Cursor',
    homeSetting: 'ENGINE_CURSOR_HOME',
    disabledSetting: 'ENGINE_CURSOR_DISABLED_HOMES',
    accountsRoot: process.env.OPEN_KRITT_CURSOR_ACCOUNTS_DIR || '/provider-homes/cursor-accounts',
    runtimeAccountsRoot: process.env.OPEN_KRITT_CURSOR_RUNTIME_ACCOUNTS_DIR || '/cursor-accounts',
    requiredFiles: cursorCredentialFiles,
    credentialFiles: () => [...cursorCredentialFiles(), '.cursor/cli-config.json'],
    anyCredentialFile: true,
  },
});

export function isSubscriptionProvider(provider) {
  return Object.hasOwn(SUBSCRIPTION_PROVIDERS, provider);
}

function loginError(message, statusCode = 422) {
  return Object.assign(new Error(message), { statusCode });
}

function splitHomes(value) {
  const text = String(value ?? '').trim();
  if (!text) return [];
  return text
    .split(text.includes(',') ? ',' : ':')
    .map((item) => item.trim().replace(/^['"]|['"]$/g, ''))
    .filter(Boolean);
}

function readRuntimeValues(runtimeConfigPath) {
  try {
    return parseEnvironmentText(readFileSync(runtimeConfigPath, 'utf8'));
  } catch {
    return {};
  }
}

function usableJsonFileSync(path) {
  try {
    const entry = lstatSync(path);
    if (!entry.isFile() || entry.isSymbolicLink() || entry.size <= 2 || entry.size > MAX_CREDENTIAL_BYTES) {
      return false;
    }
    const value = JSON.parse(readFileSync(path, 'utf8'));
    return Boolean(value) && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length > 0;
  } catch {
    return false;
  }
}

function nonEmptyFileSync(path) {
  try {
    const entry = lstatSync(path);
    return entry.isFile() && !entry.isSymbolicLink() && entry.size > 0 && entry.size <= MAX_CREDENTIAL_BYTES;
  } catch {
    return false;
  }
}

/** Whether a login folder holds the credential files the engine copies into jobs. */
export function hasLoginMaterial(provider, directory) {
  const definition = SUBSCRIPTION_PROVIDERS[provider];
  if (!definition || !directory) return false;
  const files = definition.requiredFiles();
  if (provider === 'gemini') {
    return files.every((name) => {
      if (!usableJsonFileSync(join(directory, name))) return false;
      try {
        return Boolean(JSON.parse(readFileSync(join(directory, name), 'utf8')).refresh_token);
      } catch {
        return false;
      }
    });
  }
  return files.some((name) => nonEmptyFileSync(join(directory, name)));
}

function accountEmail(provider, directory) {
  try {
    if (provider === 'gemini') {
      const value = JSON.parse(readFileSync(join(directory, '.gemini/google_accounts.json'), 'utf8'));
      return typeof value?.active === 'string' ? value.active.slice(0, 320) : null;
    }
    const value = JSON.parse(readFileSync(join(directory, '.cursor/cli-config.json'), 'utf8'));
    return typeof value?.authInfo?.email === 'string' ? value.authInfo.email.slice(0, 320) : null;
  } catch {
    return null;
  }
}

function accountFolder(definition, runtimeHome) {
  const root = resolve(definition.runtimeAccountsRoot);
  const home = resolve(String(runtimeHome || ''));
  if (dirname(home) !== root) return null;
  const folder = home.slice(root.length + 1);
  return ACCOUNT_ID_PATTERN.test(folder) ? folder : null;
}

/** Logins configured for the engine, mapped to their folders in this container. */
export function configuredSubscriptionAccounts(
  provider,
  { runtimeConfigPath = ENGINE_RUNTIME_CONFIG_PATH, definitions = SUBSCRIPTION_PROVIDERS } = {}
) {
  const definition = definitions[provider];
  if (!definition) return [];
  const values = readRuntimeValues(runtimeConfigPath);
  return splitHomes(values[definition.homeSetting])
    .map((runtimeHome) => {
      const folder = accountFolder(definition, runtimeHome);
      if (!folder) return null;
      return {
        id: folder,
        runtimeHome: join(definition.runtimeAccountsRoot, folder),
        directory: join(definition.accountsRoot, folder),
      };
    })
    .filter(Boolean);
}

export function subscriptionLoginIsConfigured(provider, options = {}) {
  return configuredSubscriptionAccounts(provider, options).some((account) =>
    hasLoginMaterial(provider, account.directory)
  );
}

function modifiedAt(directory, provider) {
  const definition = SUBSCRIPTION_PROVIDERS[provider];
  for (const name of definition.requiredFiles()) {
    try {
      return statSync(join(directory, name)).mtime.toISOString();
    } catch {
      // try the next location
    }
  }
  return null;
}

/** Account listing in the executor-view provider shape (no credential content). */
export function listSubscriptionProvider(provider, options = {}) {
  const definition = (options.definitions || SUBSCRIPTION_PROVIDERS)[provider];
  if (!definition) return null;
  const accounts = configuredSubscriptionAccounts(provider, options).map((account) => {
    const signedIn = hasLoginMaterial(provider, account.directory);
    const savedAt = signedIn ? modifiedAt(account.directory, provider) : null;
    return {
      id: account.id,
      label: accountEmail(provider, account.directory) || `${definition.shortLabel} login`,
      email: accountEmail(provider, account.directory),
      path: account.runtimeHome,
      active: signedIn,
      canRemove: true,
      status: signedIn ? 'Signed in' : 'Sign-in required',
      statusKind: signedIn ? 'available' : 'expired',
      authError: signedIn ? null : `Sign this ${definition.shortLabel} account in again.`,
      details: [
        ...(savedAt ? [{ label: 'Login saved', value: savedAt }] : []),
        {
          label: 'Usage',
          value: `${definition.shortLabel} does not report remaining usage to the CLI; the engine pauses the account when the provider reports a usage limit.`,
        },
      ],
    };
  });
  return { kind: provider, accounts };
}

async function updateHomeList(provider, runtimeHome, present, runtimeConfigPath) {
  const definition = SUBSCRIPTION_PROVIDERS[provider];
  return mutateEnvironmentFile(
    (values) => {
      const homes = splitHomes(values[definition.homeSetting]);
      const disabled = splitHomes(values[definition.disabledSetting]);
      const nextHomes = present
        ? homes.includes(runtimeHome)
          ? homes
          : [...homes, runtimeHome]
        : homes.filter((home) => home !== runtimeHome);
      const nextDisabled = present ? disabled : disabled.filter((home) => home !== runtimeHome);
      const updates = {};
      if (nextHomes.length !== homes.length) updates[definition.homeSetting] = nextHomes.join(',') || null;
      if (nextDisabled.length !== disabled.length) {
        updates[definition.disabledSetting] = nextDisabled.join(',') || null;
      }
      return Object.keys(updates).length ? updates : null;
    },
    { environmentFilePath: runtimeConfigPath }
  );
}

export function parseSubscriptionLoginInstructions(provider, rawOutput) {
  const output = stripTerminalFormatting(rawOutput);
  if (provider === 'gemini') {
    const authorizationUrl = output.match(/https:\/\/accounts\.google\.com\/[^\s<>"']+/)?.[0] || null;
    return {
      authorizationUrl,
      deviceCode: null,
      requiresInput: Boolean(authorizationUrl) && /enter the authorization code/i.test(output),
    };
  }
  const authorizationUrl =
    output.match(/https:\/\/(?:[a-z0-9-]+\.)*cursor\.(?:com|sh)\/[^\s<>"']+/i)?.[0]?.replace(/[),.;]+$/, '') || null;
  return { authorizationUrl, deviceCode: null, requiresInput: false };
}

// The Gemini CLI asks for "Login with Google" only in an interactive terminal,
// so its sign-in runs under a pseudo-terminal (util-linux `script`). A wide
// terminal keeps the authorization URL on one line.
const GEMINI_LOGIN_SETTINGS = {
  security: { auth: { selectedType: 'oauth-personal' }, folderTrust: { enabled: false } },
  privacy: { usageStatisticsEnabled: false },
  telemetry: { enabled: false },
  general: { enableAutoUpdate: false, enableAutoUpdateNotification: false },
  admin: { extensions: { enabled: false }, mcp: { enabled: false } },
  mcpServers: {},
};

function baseEnvironment(home) {
  const env = {
    PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
    HOME: home,
    XDG_CONFIG_HOME: join(home, '.config'),
    XDG_DATA_HOME: join(home, '.local/share'),
    XDG_CACHE_HOME: join(home, '.cache'),
    NO_COLOR: '1',
    LANG: 'C.UTF-8',
  };
  for (const key of [
    'NODE_EXTRA_CA_CERTS',
    'SSL_CERT_FILE',
    'SSL_CERT_DIR',
    'HTTPS_PROXY',
    'HTTP_PROXY',
    'NO_PROXY',
    'https_proxy',
    'http_proxy',
    'no_proxy',
  ]) {
    if (process.env[key]) env[key] = process.env[key];
  }
  return env;
}

export function subscriptionLoginCommand(provider, home) {
  if (provider === 'gemini') {
    return {
      command: 'script',
      args: ['-qfec', 'stty cols 4000 rows 50 2>/dev/null; exec gemini', '/dev/null'],
      env: {
        ...baseEnvironment(home),
        TERM: 'xterm-256color',
        NO_BROWSER: 'true',
        GEMINI_CLI_NO_RELAUNCH: 'true',
        GEMINI_TELEMETRY_ENABLED: 'false',
      },
    };
  }
  return {
    command: process.env.OPEN_KRITT_CURSOR_AGENT_BIN || 'cursor-agent',
    args: ['login'],
    env: { ...baseEnvironment(home), TERM: 'dumb', NO_OPEN_BROWSER: '1' },
  };
}

function publicSession(session) {
  const instructions = parseSubscriptionLoginInstructions(session.provider, session.output);
  return {
    id: session.id,
    provider: session.provider,
    status: session.status,
    authorizationUrl: instructions.authorizationUrl,
    deviceCode: null,
    requiresInput: session.status === 'waiting' && instructions.requiresInput && !session.codeSubmitted,
    message: session.message,
    createdAt: session.createdAt,
    expiresAt: session.expiresAt,
  };
}

function sessionMessage(provider, instructions, codeSubmitted) {
  const label = SUBSCRIPTION_PROVIDERS[provider].shortLabel;
  if (codeSubmitted) return `Verifying the ${label} login…`;
  if (instructions.requiresInput) return 'Sign in with Google, then paste the authorization code below.';
  if (instructions.authorizationUrl) return `Open the ${label} sign-in page to continue.`;
  return `Starting the ${label} login…`;
}

function stopChild(session, waitMs = 2000) {
  const child = session.child;
  if (!child || (child.exitCode !== null && child.exitCode !== undefined)) return Promise.resolve();
  return new Promise((resolvePromise) => {
    const timer = setTimeout(resolvePromise, waitMs);
    timer.unref?.();
    child.once?.('close', () => {
      clearTimeout(timer);
      resolvePromise();
    });
    try {
      child.kill('SIGTERM');
    } catch {
      clearTimeout(timer);
      resolvePromise();
    }
  });
}

export class SubscriptionLoginManager {
  constructor({
    spawnProcess = spawn,
    definitions = SUBSCRIPTION_PROVIDERS,
    runtimeConfigPath = ENGINE_RUNTIME_CONFIG_PATH,
    timeoutMs = SESSION_TIMEOUT_MS,
    pollMs = CREDENTIAL_POLL_MS,
    commandFor = subscriptionLoginCommand,
  } = {}) {
    this.spawnProcess = spawnProcess;
    this.definitions = definitions;
    this.runtimeConfigPath = runtimeConfigPath;
    this.timeoutMs = timeoutMs;
    this.pollMs = pollMs;
    this.commandFor = commandFor;
    this.sessions = new Map();
  }

  has(id) {
    return this.sessions.has(id);
  }

  async targetFor(provider, accountId) {
    if (!accountId) return null;
    const definition = this.definitions[provider];
    if (typeof accountId !== 'string' || !ACCOUNT_ID_PATTERN.test(accountId)) {
      throw loginError(`${definition.label} account not found.`, 404);
    }
    const root = resolve(definition.accountsRoot);
    const directory = resolve(root, accountId);
    if (dirname(directory) !== root) throw loginError(`${definition.label} account not found.`, 404);
    try {
      const entry = await lstat(directory);
      if (!entry.isDirectory() || entry.isSymbolicLink())
        throw loginError(`${definition.label} account not found.`, 404);
    } catch (error) {
      if (error?.statusCode) throw error;
      if (error?.code === 'ENOENT') throw loginError(`${definition.label} account not found.`, 404);
      throw error;
    }
    return { id: accountId, directory, runtimeHome: join(definition.runtimeAccountsRoot, accountId) };
  }

  async start(provider, accountId = null) {
    const definition = this.definitions[provider];
    if (!definition) throw loginError('Choose a Google or Cursor login.');
    const active = [...this.sessions.values()].find(
      (session) => session.provider === provider && ['starting', 'waiting'].includes(session.status)
    );
    if (active) return publicSession(active);
    const target = await this.targetFor(provider, accountId);

    const id = randomUUID();
    const createdAt = new Date();
    const folder = `account-${createdAt.toISOString().replace(/\D/g, '').slice(0, 14)}-${id.slice(0, 8)}`;
    // Sign-in always happens in a fresh private folder; only a completed login
    // replaces anything, so a failed or canceled attempt never touches an account.
    const loginHome = join(definition.accountsRoot, `.login-${id}`);
    await mkdir(definition.accountsRoot, { recursive: true, mode: 0o700 });
    await mkdir(loginHome, { recursive: true, mode: 0o700 });
    if (provider === 'gemini') {
      await mkdir(join(loginHome, '.gemini'), { recursive: true, mode: 0o700 });
      await writeFile(join(loginHome, '.gemini/settings.json'), `${JSON.stringify(GEMINI_LOGIN_SETTINGS, null, 2)}\n`, {
        mode: 0o600,
      });
    }
    const session = {
      id,
      provider,
      status: 'starting',
      message: sessionMessage(provider, {}, false),
      output: '',
      child: null,
      loginHome,
      target: target || {
        id: folder,
        directory: join(definition.accountsRoot, folder),
        runtimeHome: join(definition.runtimeAccountsRoot, folder),
        created: true,
      },
      createdAt: createdAt.toISOString(),
      expiresAt: new Date(createdAt.getTime() + this.timeoutMs).toISOString(),
      settled: false,
      codeSubmitted: false,
    };
    this.sessions.set(id, session);

    const { command, args, env } = this.commandFor(provider, loginHome);
    let child;
    try {
      child = this.spawnProcess(command, args, { cwd: loginHome, env, stdio: ['pipe', 'pipe', 'pipe'] });
    } catch {
      await this.settle(session, 'failed', `Could not start the ${definition.shortLabel} login.`);
      throw loginError(session.message, 503);
    }
    session.child = child;
    const capture = (chunk) => {
      session.output = `${session.output}${String(chunk)}`.slice(-MAX_CAPTURED_OUTPUT);
      if (session.settled) return;
      const instructions = parseSubscriptionLoginInstructions(provider, session.output);
      if (instructions.authorizationUrl) session.status = 'waiting';
      session.message = sessionMessage(provider, instructions, session.codeSubmitted);
    };
    child.stdout?.on('data', capture);
    child.stderr?.on('data', capture);
    child.once('error', () => void this.settle(session, 'failed', `Could not run the ${definition.shortLabel} login.`));
    child.once('close', (code) => void this.onClose(session, code));
    // The interactive Gemini CLI keeps running after it saves the login; finish
    // as soon as usable credentials exist.
    session.poll = setInterval(() => {
      if (!session.settled && hasLoginMaterial(provider, session.loginHome) && provider === 'gemini') {
        void this.complete(session);
      }
    }, this.pollMs);
    session.poll.unref?.();
    session.timeout = setTimeout(() => {
      void this.settle(session, 'failed', 'Login expired. Start a new login and try again.');
    }, this.timeoutMs);
    session.timeout.unref?.();
    return publicSession(session);
  }

  get(id) {
    const session = this.sessions.get(id);
    if (!session) throw loginError('Login session not found.', 404);
    return publicSession(session);
  }

  submit(id, code) {
    const session = this.sessions.get(id);
    if (!session) throw loginError('Login session not found.', 404);
    if (session.provider !== 'gemini') throw loginError('This login does not take a code.');
    if (session.status !== 'waiting' || !session.child?.stdin?.writable) {
      throw loginError('This login is not waiting for an authorization code.', 409);
    }
    if (typeof code !== 'string' || !code.trim() || code.length > 4096 || /[\r\n]/.test(code)) {
      throw loginError('Paste the single-line authorization code from Google.');
    }
    session.child.stdin.write(`${code.trim()}\r`);
    session.codeSubmitted = true;
    session.message = sessionMessage(session.provider, {}, true);
    return publicSession(session);
  }

  cancel(id) {
    const session = this.sessions.get(id);
    if (!session) throw loginError('Login session not found.', 404);
    if (!session.settled) void this.settle(session, 'canceled', 'Login canceled.');
    return publicSession(session);
  }

  async onClose(session, code) {
    if (session.settled) return;
    if (hasLoginMaterial(session.provider, session.loginHome) && (code === 0 || session.provider === 'gemini')) {
      await this.complete(session);
      return;
    }
    await this.settle(
      session,
      'failed',
      code === 0 && session.provider === 'cursor'
        ? 'Cursor finished signing in, but saved its login where Open-Kritt does not look for it. Set OPEN_KRITT_CURSOR_CREDENTIAL_FILES and ENGINE_CURSOR_CREDENTIAL_FILES to its location.'
        : 'Login did not complete. Start a new login and try again.'
    );
  }

  async complete(session) {
    if (session.settled || session.completing) return;
    session.completing = true;
    const definition = this.definitions[session.provider];
    // Stop the CLI before moving its folder so nothing is written mid-move.
    await stopChild(session);
    try {
      const { target } = session;
      if (target.created) {
        await rename(session.loginHome, target.directory);
      } else {
        for (const name of definition.credentialFiles()) {
          const source = join(session.loginHome, name);
          try {
            const entry = await lstat(source);
            if (!entry.isFile() || entry.isSymbolicLink()) continue;
          } catch {
            continue;
          }
          const destination = join(target.directory, name);
          await mkdir(dirname(destination), { recursive: true, mode: 0o700 });
          const temporary = `${destination}.${session.id}.tmp`;
          await copyFile(source, temporary);
          await chmod(temporary, 0o600);
          await rename(temporary, destination);
        }
      }
      await updateHomeList(session.provider, target.runtimeHome, true, this.runtimeConfigPath);
      await this.settle(session, 'completed', `${definition.shortLabel} login saved.`);
    } catch {
      await this.settle(session, 'failed', `The ${definition.shortLabel} login could not be saved.`);
    }
  }

  async settle(session, status, message) {
    if (session.settled) return;
    session.settled = true;
    session.status = status;
    session.message = message;
    clearTimeout(session.timeout);
    clearInterval(session.poll);
    const child = session.child;
    session.child = null;
    try {
      child?.kill('SIGTERM');
    } catch {
      // already exited
    }
    session.output = status === 'completed' ? '' : session.output;
    await rm(session.loginHome, { recursive: true, force: true });
  }

  async removeAccount(provider, accountId) {
    const definition = this.definitions[provider];
    if (!definition) throw loginError('Choose a Google or Cursor account.', 404);
    const active = [...this.sessions.values()].some(
      (session) => session.provider === provider && ['starting', 'waiting'].includes(session.status)
    );
    if (active)
      throw loginError(`Finish or cancel the ${definition.shortLabel} login before removing an account.`, 409);
    const target = await this.targetFor(provider, accountId);
    await updateHomeList(provider, target.runtimeHome, false, this.runtimeConfigPath);
    await rm(target.directory, { recursive: true, force: true });
    return { provider, accountId, removed: true };
  }
}

/** One login manager for the routes: Codex/Claude stay on their existing manager. */
export function combineLoginManagers(primary, subscription) {
  return {
    start: (provider, accountId) =>
      isSubscriptionProvider(provider) ? subscription.start(provider, accountId) : primary.start(provider, accountId),
    get: (id) => (subscription.has(id) ? subscription.get(id) : primary.get(id)),
    submit: (id, code) => (subscription.has(id) ? subscription.submit(id, code) : primary.submit(id, code)),
    cancel: (id) => (subscription.has(id) ? subscription.cancel(id) : primary.cancel(id)),
    removeAccount: (provider, accountId) =>
      isSubscriptionProvider(provider)
        ? subscription.removeAccount(provider, accountId)
        : primary.removeAccount(provider, accountId),
    startWeeklyUsage: (accountId) => primary.startWeeklyUsage(accountId),
  };
}

export const subscriptionLoginManager = new SubscriptionLoginManager();
