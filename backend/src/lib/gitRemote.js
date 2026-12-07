// Server-side `git ls-remote` for remote repository sources.
//
// The token never reaches the command line, the remote URL or a config file:
// it is passed as an `http.<repository url>.extraHeader` Basic auth header
// through GIT_CONFIG_COUNT/GIT_CONFIG_KEY_n/GIT_CONFIG_VALUE_n in the child
// environment. User/system git configuration, credential helpers, prompts and
// every protocol except https are disabled; output and run time are capped.

import { execFile } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const PASSTHROUGH_ENV = [
  'PATH',
  'LANG',
  'LC_ALL',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'GIT_SSL_CAINFO',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'NO_PROXY',
  'http_proxy',
  'https_proxy',
  'no_proxy',
];
export const LS_REMOTE_TIMEOUT_MS = 30_000;
export const LS_REMOTE_MAX_BYTES = 8 * 1024 * 1024;
const MAX_REFS = 50_000;
const MAX_REF_LENGTH = 1024;
const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;

export class GitRemoteError extends Error {
  constructor(message, code = 'git_remote_failed', status = 502) {
    super(message);
    this.name = 'GitRemoteError';
    this.code = code;
    this.status = status;
  }
}

export function basicAuthHeaderValue(token) {
  return `Basic ${Buffer.from(`:${token}`, 'utf8').toString('base64')}`;
}

// Remove a token, its Basic header form and URL credentials from text.
export function redactGitText(text, secrets = []) {
  let value = `${text ?? ''}`;
  const literals = [];
  for (const secret of secrets) {
    if (!secret) continue;
    literals.push(secret, Buffer.from(`:${secret}`, 'utf8').toString('base64'));
  }
  for (const literal of literals.sort((a, b) => b.length - a.length)) value = value.split(literal).join('[REDACTED]');
  return value
    .replace(/(authorization\s*:\s*(?:basic|bearer)\s+)\S+/gi, '$1[REDACTED]')
    .replace(/\b(https?:\/\/[^\s/:@]+:)[^\s@/]+@/gi, '$1[REDACTED]@');
}

// Environment for one git invocation against `repositoryUrl`.
export function gitEnvironment(
  repositoryUrl,
  token,
  { home, allowFileProtocol = false, sourceEnv = process.env } = {}
) {
  const env = {};
  for (const key of PASSTHROUGH_ENV) if (sourceEnv[key]) env[key] = sourceEnv[key];
  const config = [
    ['credential.helper', ''],
    ['core.hooksPath', '/dev/null'],
    ['protocol.allow', 'never'],
    ['protocol.https.allow', 'always'],
    ['protocol.file.allow', allowFileProtocol ? 'always' : 'never'],
    ['http.followRedirects', 'false'],
  ];
  if (token) config.push([`http.${repositoryUrl}.extraHeader`, `Authorization: ${basicAuthHeaderValue(token)}`]);
  Object.assign(env, {
    HOME: home,
    XDG_CONFIG_HOME: home,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_TERMINAL_PROMPT: '0',
    GIT_LFS_SKIP_SMUDGE: '1',
    GCM_INTERACTIVE: 'never',
    GIT_CONFIG_COUNT: String(config.length),
  });
  config.forEach(([key, value], index) => {
    env[`GIT_CONFIG_KEY_${index}`] = key;
    env[`GIT_CONFIG_VALUE_${index}`] = value;
  });
  return env;
}

function execGit(args, env, { timeoutMs, maxBytes, gitBinary }) {
  return new Promise((resolve) => {
    execFile(
      gitBinary,
      args,
      { env, timeout: timeoutMs, killSignal: 'SIGKILL', maxBuffer: maxBytes, windowsHide: true },
      (error, stdout, stderr) => resolve({ error, stdout: `${stdout ?? ''}`, stderr: `${stderr ?? ''}` })
    );
  });
}

// Run `git ls-remote --symref <url> HEAD refs/heads/* refs/tags/*` and parse it.
export async function lsRemote(
  repositoryUrl,
  {
    token = null,
    timeoutMs = LS_REMOTE_TIMEOUT_MS,
    maxBytes = LS_REMOTE_MAX_BYTES,
    gitBinary = 'git',
    allowFileProtocol = false,
  } = {}
) {
  if (!/^https:\/\//.test(repositoryUrl) && !(allowFileProtocol && /^file:\/\//.test(repositoryUrl))) {
    throw new GitRemoteError('Only https repository URLs are supported.', 'invalid_repository', 400);
  }
  const home = await mkdtemp(join(tmpdir(), 'open-kritt-ls-remote-'));
  try {
    const env = gitEnvironment(repositoryUrl, token, { home, allowFileProtocol });
    const { error, stdout, stderr } = await execGit(
      ['ls-remote', '--symref', repositoryUrl, 'HEAD', 'refs/heads/*', 'refs/tags/*'],
      env,
      { timeoutMs, maxBytes, gitBinary }
    );
    if (error) {
      if (error.killed || error.signal === 'SIGKILL') {
        throw new GitRemoteError(
          `The repository did not answer within ${Math.round(timeoutMs / 1000)} seconds.`,
          'git_remote_timeout',
          504
        );
      }
      if (error.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
        throw new GitRemoteError('The repository advertises too many references.', 'git_remote_too_large', 502);
      }
      if (error.code === 'ENOENT') throw new GitRemoteError('git is not installed on the server.', 'git_missing', 500);
      const detail = redactGitText(stderr || error.message, [token])
        .trim()
        .slice(-600);
      const authFailed =
        /authentication failed|could not read username|\b401\b|\b403\b|terminal prompts disabled/i.test(detail);
      throw new GitRemoteError(
        authFailed
          ? 'Azure DevOps rejected the token for this repository (check that it is valid, not expired, and has Code: Read).'
          : `git ls-remote failed: ${detail || 'unknown error'}`,
        authFailed ? 'git_remote_auth_failed' : 'git_remote_failed',
        502
      );
    }
    return parseLsRemote(stdout);
  } finally {
    await rm(home, { recursive: true, force: true });
  }
}

function safeRefName(name) {
  return (
    typeof name === 'string' &&
    name.length > 0 &&
    name.length <= MAX_REF_LENGTH &&
    !/[\p{Cc} ~^:?*[\\]/u.test(name) &&
    !name.includes('..') &&
    !name.startsWith('/') &&
    !name.endsWith('/') &&
    !name.endsWith('.lock')
  );
}

// Parse `git ls-remote --symref` output into branches, tags and the default
// branch. Lines that do not match the expected shape are ignored.
export function parseLsRemote(output) {
  const branches = new Map();
  const tags = new Map();
  const peeled = new Map();
  let defaultBranch = null;
  let headCommit = null;
  const lines = `${output ?? ''}`.split('\n').slice(0, MAX_REFS * 2);
  for (const line of lines) {
    const trimmed = line.replace(/\r$/, '');
    if (!trimmed) continue;
    const symref = /^ref: refs\/heads\/(\S+)\tHEAD$/.exec(trimmed);
    if (symref) {
      if (safeRefName(symref[1])) defaultBranch = symref[1];
      continue;
    }
    const parts = trimmed.split('\t');
    if (parts.length !== 2) continue;
    const [commit, ref] = parts;
    if (!SHA_RE.test(commit)) continue;
    if (ref === 'HEAD') {
      headCommit = commit;
    } else if (ref.startsWith('refs/heads/')) {
      const name = ref.slice('refs/heads/'.length);
      if (safeRefName(name)) branches.set(name, commit);
    } else if (ref.startsWith('refs/tags/')) {
      let name = ref.slice('refs/tags/'.length);
      if (name.endsWith('^{}')) {
        name = name.slice(0, -3);
        if (safeRefName(name)) peeled.set(name, commit);
      } else if (safeRefName(name)) {
        tags.set(name, commit);
      }
    }
  }
  // Annotated tags: use the commit they point to, not the tag object.
  for (const [name, commit] of peeled) tags.set(name, commit);
  const sorted = (map) =>
    [...map.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([name, commit]) => ({ name, commit }));
  if (defaultBranch && !branches.has(defaultBranch)) defaultBranch = null;
  return { branches: sorted(branches), tags: sorted(tags), defaultBranch, headCommit };
}
