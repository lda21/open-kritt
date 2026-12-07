// Branch/tag listing and ref -> commit resolution for remote repositories.
//
// One module with a provider switch: `github` (below) and `azure-devops`
// (repositoryRefsAzureDevOps.js: stored token, allowlist checked first, fails
// closed). Every provider returns the same shapes:
//   listRepositoryRefs(repository)   -> { branches: [{name, commit}], tags: [{name, commit}], defaultBranch }
//   resolveRepositoryRef(repo, ref)  -> { commit (40-hex), ref, kind: 'branch' | 'tag' | 'commit' }
// Errors are RepositoryRefError with a stable `code` and an HTTP status.
//
// The GitHub provider runs `git ls-remote` over HTTPS only, with a timeout, no
// system/global git config, no credential helper, file protocol disabled and
// no terminal prompt. A GITHUB_TOKEN in the backend environment (not set by the
// default Compose file) is handed to git through GIT_ASKPASS and the
// environment, never on the command line, and is never logged or returned.

import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { isAzureDevOpsRepository, looksLikeAzureDevOpsUrl } from './azureDevOps.js';
import { isValidGithubRepoInput, normalizeGithubRepo } from './constants.js';
import * as azureDevOpsRefs from './repositoryRefsAzureDevOps.js';

export const GIT_TIMEOUT_MS = 20_000;
export const MAX_LS_REMOTE_BYTES = 16 * 1024 * 1024;
export const MAX_REFS_PER_KIND = 1000;
const FULL_COMMIT_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
// Conservative subset of git ref names: no leading dash, no "..", no control characters or spaces.
const REF_NAME_RE = /^(?!-)(?!.*\.\.)(?!.*\/\/)(?!.*\.lock$)[A-Za-z0-9._/+@-]{1,255}$/;
const GIT_ENV_KEYS = [
  'PATH',
  'TMPDIR',
  'LANG',
  'LC_ALL',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'GIT_SSL_CAINFO',
  'HTTPS_PROXY',
  'https_proxy',
  'HTTP_PROXY',
  'http_proxy',
  'NO_PROXY',
  'no_proxy',
];

export class RepositoryRefError extends Error {
  constructor(code, message, status = 422) {
    super(message);
    this.name = 'RepositoryRefError';
    this.code = code;
    this.status = status;
  }
}

export function isFullCommitSha(value) {
  return typeof value === 'string' && FULL_COMMIT_RE.test(value.trim());
}

/** Which provider serves a repository string; throws for unsupported input. */
export function providerFor(repository) {
  const text = typeof repository === 'string' ? repository.trim() : '';
  if (!text) throw new RepositoryRefError('repository_required', 'A repository is required.');
  if (text.length > 500) throw new RepositoryRefError('repository_invalid', 'The repository is too long.');
  if (isAzureDevOpsRepository(text) || looksLikeAzureDevOpsUrl(text)) {
    return { provider: 'azure-devops', repoFull: text };
  }
  if (isValidGithubRepoInput(text)) return { provider: 'github', repoFull: normalizeGithubRepo(text) };
  throw new RepositoryRefError(
    'repository_unsupported',
    'Use a GitHub repository (owner/repo or https://github.com/owner/repo) or an Azure DevOps repository URL ' +
      '(https://dev.azure.com/org/project/_git/repo).'
  );
}

/** Parse `git ls-remote --symref` output. Unknown or malformed lines are ignored. */
export function parseLsRemote(output) {
  const branches = new Map();
  const tags = new Map();
  const peeled = new Map();
  let defaultBranch = null;
  for (const line of String(output || '').split('\n')) {
    const symref = /^ref: refs\/heads\/(\S+)\tHEAD$/.exec(line);
    if (symref) {
      defaultBranch = symref[1];
      continue;
    }
    const match = /^([0-9a-f]{40}|[0-9a-f]{64})\t(refs\/(?:heads|tags)\/\S+)$/.exec(line);
    if (!match) continue;
    const [, commit, ref] = match;
    if (ref.startsWith('refs/heads/')) {
      branches.set(ref.slice('refs/heads/'.length), commit);
    } else if (ref.endsWith('^{}')) {
      peeled.set(ref.slice('refs/tags/'.length, -3), commit);
    } else {
      tags.set(ref.slice('refs/tags/'.length), commit);
    }
  }
  const list = (map) =>
    [...map.entries()]
      .map(([name, commit]) => ({ name, commit: peeled.get(name) ?? commit }))
      .sort((left, right) => left.name.localeCompare(right.name));
  return {
    branches: list(branches),
    tags: list(tags),
    defaultBranch: defaultBranch && branches.has(defaultBranch) ? defaultBranch : null,
  };
}

async function defaultRunGit(args, { token = process.env.GITHUB_TOKEN || '' } = {}) {
  const home = await mkdtemp(path.join(tmpdir(), 'open-kritt-refs-'));
  try {
    const env = Object.fromEntries(
      GIT_ENV_KEYS.filter((key) => process.env[key]).map((key) => [key, process.env[key]])
    );
    Object.assign(env, {
      HOME: home,
      XDG_CONFIG_HOME: home,
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_TERMINAL_PROMPT: '0',
      GIT_ALLOW_PROTOCOL: 'https',
    });
    const config = ['-c', 'protocol.file.allow=never', '-c', 'credential.helper=', '-c', 'http.followRedirects=false'];
    if (token) {
      const askpass = path.join(home, 'askpass.sh');
      await writeFile(
        askpass,
        '#!/bin/sh\ncase "$1" in\n  *Username*) printf \'%s\\n\' x-access-token ;;\n  *) printf \'%s\\n\' "$GITHUB_TOKEN" ;;\nesac\n',
        { mode: 0o700 }
      );
      Object.assign(env, { GIT_ASKPASS: askpass, GITHUB_TOKEN: token });
      config.push('-c', `core.askPass=${askpass}`);
    } else {
      env.GIT_ASKPASS = '/bin/false';
    }
    return await new Promise((resolve, reject) => {
      execFile(
        'git',
        [...config, ...args],
        { env, timeout: GIT_TIMEOUT_MS, maxBuffer: MAX_LS_REMOTE_BYTES, windowsHide: true },
        (error, stdout) => {
          // git's stderr can quote URLs; it is deliberately dropped.
          if (error) reject(error.killed ? new Error('timeout') : new Error('git failed'));
          else resolve(stdout);
        }
      );
    });
  } finally {
    await rm(home, { recursive: true, force: true });
  }
}

async function githubLsRemote(repoFull, patterns, runGit) {
  const url = `https://github.com/${repoFull}.git`;
  try {
    return await runGit(['ls-remote', '--symref', '--', url, ...patterns]);
  } catch (error) {
    if (error?.message === 'timeout') {
      throw new RepositoryRefError('repository_timeout', 'GitHub did not answer in time. Try again.', 504);
    }
    throw new RepositoryRefError(
      'repository_unavailable',
      'The repository was not found or is not accessible. For a private repository without a configured token, ' +
        'enter the full 40-character commit SHA.',
      422
    );
  }
}

function capped(items) {
  return items.slice(0, MAX_REFS_PER_KIND);
}

const PROVIDERS = {
  github: {
    async list(repoFull, runGit) {
      const parsed = parseLsRemote(await githubLsRemote(repoFull, ['HEAD', 'refs/heads/*', 'refs/tags/*'], runGit));
      return {
        branches: capped(parsed.branches),
        tags: capped(parsed.tags),
        defaultBranch: parsed.defaultBranch,
        truncated: parsed.branches.length > MAX_REFS_PER_KIND || parsed.tags.length > MAX_REFS_PER_KIND,
      };
    },
    async resolve(repoFull, ref, kind, runGit) {
      const patterns = ref === 'HEAD' ? ['HEAD', 'refs/heads/*'] : [`refs/heads/${ref}`, `refs/tags/${ref}`];
      if (ref !== 'HEAD') patterns.push(`refs/tags/${ref}^{}`);
      const parsed = parseLsRemote(await githubLsRemote(repoFull, patterns, runGit));
      if (ref === 'HEAD') {
        const branch = parsed.branches.find((item) => item.name === parsed.defaultBranch);
        if (!branch) throw new RepositoryRefError('ref_not_found', 'The default branch could not be resolved.');
        return { commit: branch.commit, ref: branch.name, kind: 'branch' };
      }
      const branch = parsed.branches.find((item) => item.name === ref);
      const tag = parsed.tags.find((item) => item.name === ref);
      // Without a hint, git's own order applies: a tag wins over a branch of the same name.
      const chosen = kind === 'branch' ? branch : kind === 'tag' ? tag : (tag ?? branch);
      if (!chosen)
        throw new RepositoryRefError(
          'ref_not_found',
          `No branch or tag named "${ref}" was found. For a specific commit, enter its full 40-character SHA.`
        );
      return { commit: chosen.commit, ref, kind: chosen === tag ? 'tag' : 'branch' };
    },
  },
};

export async function listRepositoryRefs(repository, { runGit = defaultRunGit, azureDevOps = azureDevOpsRefs } = {}) {
  const { provider, repoFull } = providerFor(repository);
  if (provider === 'azure-devops') return azureDevOps.listRepositoryRefs(repoFull);
  return PROVIDERS[provider].list(repoFull, runGit);
}

/** Check that the repository answers (and, for Azure DevOps, that the stored token and allowlist admit it). */
export async function testRepositoryConnection(
  repository,
  { runGit = defaultRunGit, azureDevOps = azureDevOpsRefs } = {}
) {
  const { provider, repoFull } = providerFor(repository);
  if (provider === 'azure-devops') return azureDevOps.testConnection(repoFull);
  const refs = await PROVIDERS[provider].list(repoFull, runGit);
  return { ok: true, ...(refs.defaultBranch ? { defaultBranch: refs.defaultBranch } : {}) };
}

/**
 * Resolve a branch, tag, full commit SHA or HEAD (the default branch) to one commit.
 * A full commit SHA is returned as given (lower-cased) without a network call.
 */
export async function resolveRepositoryRef(
  repository,
  ref,
  { kind = null, runGit = defaultRunGit, azureDevOps = azureDevOpsRefs } = {}
) {
  const { provider, repoFull } = providerFor(repository);
  if (provider === 'azure-devops') {
    // The Azure DevOps provider validates the ref itself; a kind hint disambiguates a branch/tag name.
    const text = typeof ref === 'string' ? ref.trim() : '';
    const qualified =
      text && !isFullCommitSha(text) && !text.startsWith('refs/') && (kind === 'branch' || kind === 'tag')
        ? `refs/${kind === 'branch' ? 'heads' : 'tags'}/${text}`
        : text;
    return azureDevOps.resolveRepositoryRef(repoFull, qualified);
  }
  const text = typeof ref === 'string' && ref.trim() ? ref.trim() : 'HEAD';
  if (isFullCommitSha(text)) return { commit: text.toLowerCase(), ref: text.toLowerCase(), kind: 'commit' };
  if (text !== 'HEAD' && !REF_NAME_RE.test(text)) {
    throw new RepositoryRefError('ref_invalid', 'The branch or tag name is not valid.');
  }
  const hint = kind === 'branch' || kind === 'tag' ? kind : null;
  return PROVIDERS[provider].resolve(repoFull, text, hint, runGit);
}
