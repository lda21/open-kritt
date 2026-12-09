import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { mutateEnvironmentFile, parseEnvironmentText } from './environmentFile.js';
import { ENGINE_RUNTIME_CONFIG_PATH } from './runtimeSettings.js';

// Accounts are switched off by listing their login home in the engine's live
// runtime config. The engine reads these lists for every job, so a change is
// live: a disabled login takes no new work and leaves the model catalog.
export const DISABLED_HOME_SETTINGS = Object.freeze({
  codex: 'ENGINE_CODEX_DISABLED_HOMES',
  claude: 'ENGINE_CLAUDE_DISABLED_HOMES',
  gemini: 'ENGINE_GEMINI_DISABLED_HOMES',
  cursor: 'ENGINE_CURSOR_DISABLED_HOMES',
});
const HOME_SETTINGS = Object.freeze({
  codex: 'ENGINE_CODEX_HOME',
  claude: 'ENGINE_CLAUDE_HOME',
  gemini: 'ENGINE_GEMINI_HOME',
  cursor: 'ENGINE_CURSOR_HOME',
});
const INITIAL_HOMES = Object.freeze({
  codex:
    process.env.OPEN_KRITT_CODEX_INITIAL_HOME || process.env.OPEN_KRITT_CODEX_RUNTIME_PRIMARY_HOME || '/root/.codex',
  claude:
    process.env.OPEN_KRITT_CLAUDE_INITIAL_HOME || process.env.OPEN_KRITT_CLAUDE_RUNTIME_PRIMARY_HOME || '/root/.claude',
  // Subscription logins have no default home: only accounts added in Accounts exist.
  gemini: '',
  cursor: '',
});
const ACCOUNT_STATUS_FILENAME = 'account-status.json';
const ACCOUNT_STATES = new Set(['available', 'probing', 'exhausted', 'disabled']);
const PROGRAM_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const ERROR_CLASS_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;
const MAX_STATUS_BYTES = 1024 * 1024;

function enablementError(message, statusCode = 422) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

export function splitHomeList(value) {
  const text = String(value ?? '').trim();
  if (!text) return [];
  if (text.startsWith('[')) {
    try {
      const parsed = JSON.parse(text);
      return Array.isArray(parsed) ? parsed.map((item) => String(item).trim()).filter(Boolean) : [];
    } catch {
      return [];
    }
  }
  return text
    .split(text.includes(',') ? ',' : ':')
    .map((item) => item.trim().replace(/^['"]|['"]$/g, ''))
    .filter(Boolean);
}

function runtimeValues(runtimeConfigPath) {
  try {
    return parseEnvironmentText(readFileSync(runtimeConfigPath, 'utf8'));
  } catch {
    return {};
  }
}

function configuredHomes(provider, values) {
  const key = HOME_SETTINGS[provider];
  return splitHomeList(Object.hasOwn(values, key) ? values[key] : INITIAL_HOMES[provider]);
}

function normalizedHome(value) {
  return String(value || '')
    .trim()
    .replace(/\/+$/, '');
}

export function readDisabledHomes({ runtimeConfigPath = ENGINE_RUNTIME_CONFIG_PATH } = {}) {
  const values = runtimeValues(runtimeConfigPath);
  return Object.fromEntries(
    Object.entries(DISABLED_HOME_SETTINGS).map(([provider, key]) => [
      provider,
      new Set(splitHomeList(values[key]).map(normalizedHome)),
    ])
  );
}

export function accountIsEnabled(provider, path, disabledHomes) {
  const disabled = disabledHomes?.[provider];
  if (!disabled || !path) return true;
  const home = normalizedHome(path);
  return !disabled.has(home) && !(provider === 'codex' && disabled.has(home.replace(/\/\.codex$/, '')));
}

/**
 * Switch one configured login on or off. `path` is the login home the engine
 * uses (as shown in the Accounts grid); it must be one of the provider's
 * configured homes, so the list can never name an arbitrary path.
 */
export async function setAccountEnabled(
  provider,
  path,
  enabled,
  { runtimeConfigPath = ENGINE_RUNTIME_CONFIG_PATH, mutate = mutateEnvironmentFile } = {}
) {
  const key = DISABLED_HOME_SETTINGS[provider];
  if (!key) throw enablementError('Only signed-in provider logins can be switched on or off.', 404);
  if (typeof enabled !== 'boolean') throw enablementError('Send enabled as true or false.');
  const home = normalizedHome(path);
  if (!home || home.length > 1000 || /[\r\n,]/.test(home)) throw enablementError('Account not found.', 404);
  if (!runtimeConfigPath) throw enablementError('The engine runtime config is not available.', 503);
  let found = false;
  let nextDisabled = [];
  await mutate(
    (values) => {
      found = configuredHomes(provider, values).map(normalizedHome).includes(home);
      if (!found) return null;
      const current = splitHomeList(values[key]).map(normalizedHome);
      nextDisabled = enabled
        ? current.filter((candidate) => candidate !== home)
        : current.includes(home)
          ? current
          : [...current, home];
      if (nextDisabled.length === current.length && nextDisabled.every((item, index) => item === current[index])) {
        return null;
      }
      return { [key]: nextDisabled.length ? nextDisabled.join(',') : null };
    },
    { environmentFilePath: runtimeConfigPath }
  );
  if (!found) throw enablementError('Account not found.', 404);
  return { provider, path: home, enabled };
}

function safeIso(value) {
  if (typeof value !== 'string' || value.length > 40) return null;
  return Number.isNaN(Date.parse(value)) ? null : value;
}

function safeList(values, pattern) {
  if (!Array.isArray(values)) return null;
  return values.filter((value) => typeof value === 'string' && pattern.test(value)).slice(0, 50);
}

function safeEngineAccount(entry) {
  if (!entry || typeof entry !== 'object' || !DISABLED_HOME_SETTINGS[entry.provider]) return null;
  const path = normalizedHome(entry.path);
  if (!path || path.length > 1000) return null;
  return {
    provider: entry.provider,
    path,
    engine: {
      state: ACCOUNT_STATES.has(entry.state) ? entry.state : null,
      exhaustedUntil: safeIso(entry.exhaustedUntil),
      providerResetAt: safeIso(entry.providerResetAt),
      entitledPrograms: safeList(entry.entitledPrograms, PROGRAM_PATTERN),
      deniedPrograms: safeList(entry.deniedPrograms, PROGRAM_PATTERN) || [],
      lastErrorClass:
        typeof entry.lastErrorClass === 'string' && ERROR_CLASS_PATTERN.test(entry.lastErrorClass)
          ? entry.lastErrorClass
          : null,
      lastErrorAt: safeIso(entry.lastErrorAt),
      lastSuccessAt: safeIso(entry.lastSuccessAt),
    },
  };
}

/** The engine's per-login health (no credentials), keyed by `${provider}:${path}`. */
export function readEngineAccountStatus({
  statusPath = join(dirname(ENGINE_RUNTIME_CONFIG_PATH), ACCOUNT_STATUS_FILENAME),
} = {}) {
  try {
    const text = readFileSync(statusPath, 'utf8');
    if (text.length > MAX_STATUS_BYTES) return { generatedAt: null, accounts: new Map() };
    const payload = JSON.parse(text);
    const accounts = new Map();
    for (const entry of Array.isArray(payload?.accounts) ? payload.accounts : []) {
      const account = safeEngineAccount(entry);
      if (account) accounts.set(`${account.provider}:${account.path}`, account.engine);
    }
    return { generatedAt: safeIso(payload?.generatedAt), accounts };
  } catch {
    return { generatedAt: null, accounts: new Map() };
  }
}
