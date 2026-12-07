// Pin every Azure DevOps repository of a new scan to its full commit SHA
// before the scan is stored, so the scan row never holds "HEAD" or a moving
// branch for Azure DevOps sources. Resolution also checks the token and the
// repository allowlist, so a scan that could not be cloned is refused up front.

import { ValidationError } from './validation.js';
import { resolveRepositoryRef } from './repositoryRefs.js';

export async function pinAzureDevOpsRevisions(valid, { resolveRef = resolveRepositoryRef } = {}) {
  const errors = [];
  const pin = async (ref, field) => {
    try {
      const resolved = await resolveRef(ref.repoFull, ref.commitSha);
      if (!/^[0-9a-f]{40}$/.test(resolved?.commit || '')) throw new Error('The ref did not resolve to a commit.');
      return resolved.commit;
    } catch (error) {
      errors.push({ field, message: error?.message || 'The Azure DevOps ref could not be resolved.' });
      return ref.commitSha;
    }
  };
  const pinned = { ...valid };
  if (valid.repoKind === 'remote' && valid.repoProvider === 'azure-devops') {
    pinned.commitSha = await pin(valid, 'target.commit_sha');
  }
  pinned.dependencies = [];
  for (const [index, dep] of (valid.dependencies || []).entries()) {
    if (dep.kind === 'remote' && dep.provider === 'azure-devops') {
      pinned.dependencies.push({ ...dep, commitSha: await pin(dep, `dependencies[${index}].commit_sha`) });
    } else {
      pinned.dependencies.push(dep);
    }
  }
  if (errors.length) throw new ValidationError(errors);
  return pinned;
}
