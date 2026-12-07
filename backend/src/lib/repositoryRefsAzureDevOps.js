// Azure DevOps provider for repository references: list branches/tags, resolve
// a ref to its immutable commit, and test the connection. Uses only the git
// protocol (`git ls-remote` against dev.azure.com), with the stored token after
// the allowlist check; no Azure DevOps REST API is needed.

import { parseAzureDevOpsUrl } from './azureDevOps.js';
import { lsRemote as defaultLsRemote, GitRemoteError } from './gitRemote.js';
import { azureDevOpsTokenForRepository } from './repositoryCredentials.js';

const FULL_SHA_RE = /^[0-9a-fA-F]{40}$/;
const PARTIAL_SHA_RE = /^[0-9a-fA-F]{7,39}$/;

export class RepositoryRefError extends Error {
  constructor(message, code, status = 400) {
    super(message);
    this.name = 'RepositoryRefError';
    this.code = code;
    this.status = status;
  }
}

export function createAzureDevOpsRefsProvider({
  tokenForRepository = azureDevOpsTokenForRepository,
  lsRemote = defaultLsRemote,
} = {}) {
  async function remoteRefs(repository) {
    const parsed = parseAzureDevOpsUrl(repository);
    if (!parsed.ok) throw new RepositoryRefError(parsed.message, 'invalid_repository', 400);
    // Fails closed when no token is stored or the repository is not allowlisted.
    const token = await tokenForRepository(parsed.canonicalUrl);
    const refs = await lsRemote(parsed.canonicalUrl, { token });
    return { parsed, refs };
  }

  async function listRepositoryRefs(repository) {
    const { refs } = await remoteRefs(repository);
    return { branches: refs.branches, tags: refs.tags, defaultBranch: refs.defaultBranch };
  }

  async function resolveRepositoryRef(repository, ref) {
    const requested = `${ref ?? ''}`.trim();
    if (requested.length > 1024 || /\p{Cc}/u.test(requested)) {
      throw new RepositoryRefError('The ref is invalid.', 'invalid_ref', 400);
    }
    const { refs } = await remoteRefs(repository);
    if (FULL_SHA_RE.test(requested)) return { commit: requested.toLowerCase(), ref: requested, kind: 'commit' };
    const branches = new Map(refs.branches.map((item) => [item.name, item.commit]));
    const tags = new Map(refs.tags.map((item) => [item.name, item.commit]));
    if (!requested || requested === 'HEAD') {
      if (!refs.defaultBranch) {
        throw new RepositoryRefError('The repository has no default branch.', 'ref_not_found', 404);
      }
      return { commit: branches.get(refs.defaultBranch), ref: refs.defaultBranch, kind: 'branch' };
    }
    if (requested.startsWith('refs/heads/')) {
      const name = requested.slice('refs/heads/'.length);
      if (branches.has(name)) return { commit: branches.get(name), ref: name, kind: 'branch' };
    } else if (requested.startsWith('refs/tags/')) {
      const name = requested.slice('refs/tags/'.length);
      if (tags.has(name)) return { commit: tags.get(name), ref: name, kind: 'tag' };
    } else {
      const branch = branches.get(requested);
      const tag = tags.get(requested);
      if (branch && tag && branch !== tag) {
        throw new RepositoryRefError(
          `"${requested}" is both a branch and a tag. Use refs/heads/${requested} or refs/tags/${requested}.`,
          'ambiguous_ref',
          409
        );
      }
      if (branch) return { commit: branch, ref: requested, kind: 'branch' };
      if (tag) return { commit: tag, ref: requested, kind: 'tag' };
    }
    if (PARTIAL_SHA_RE.test(requested)) {
      throw new RepositoryRefError('Use the full 40-character commit SHA.', 'invalid_ref', 400);
    }
    throw new RepositoryRefError(`No branch or tag named "${requested}" was found.`, 'ref_not_found', 404);
  }

  async function testConnection(repository) {
    const { refs } = await remoteRefs(repository);
    return { ok: true, defaultBranch: refs.defaultBranch || undefined };
  }

  return { listRepositoryRefs, resolveRepositoryRef, testConnection };
}

const defaultProvider = createAzureDevOpsRefsProvider();
export const listRepositoryRefs = (repository) => defaultProvider.listRepositoryRefs(repository);
export const resolveRepositoryRef = (repository, ref) => defaultProvider.resolveRepositoryRef(repository, ref);
export const testConnection = (repository) => defaultProvider.testConnection(repository);
export { GitRemoteError };
