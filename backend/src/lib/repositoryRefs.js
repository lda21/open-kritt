// Repository references (branches, tags, ref → commit) by provider.
// This branch only knows Azure DevOps; the GitHub provider is added by the
// launch-UI work and combined at integration.

import { isAzureDevOpsRepository, looksLikeAzureDevOpsUrl } from './azureDevOps.js';
import * as azureDevOps from './repositoryRefsAzureDevOps.js';

export class RepositoryProviderError extends Error {
  constructor(message, code = 'unsupported_repository', status = 400) {
    super(message);
    this.name = 'RepositoryProviderError';
    this.code = code;
    this.status = status;
  }
}

export function repositoryProvider(repository) {
  if (isAzureDevOpsRepository(repository) || looksLikeAzureDevOpsUrl(repository)) return 'azure-devops';
  return null;
}

function providerFor(repository, providers) {
  const id = repositoryProvider(repository);
  const provider = id ? providers[id] : null;
  if (!provider) throw new RepositoryProviderError('Unsupported repository URL.', 'unsupported_repository', 400);
  return provider;
}

const PROVIDERS = { 'azure-devops': azureDevOps };

export function listRepositoryRefs(repository, { providers = PROVIDERS } = {}) {
  return providerFor(repository, providers).listRepositoryRefs(repository);
}

export function resolveRepositoryRef(repository, ref, { providers = PROVIDERS } = {}) {
  return providerFor(repository, providers).resolveRepositoryRef(repository, ref);
}

export function testRepositoryConnection(repository, { providers = PROVIDERS } = {}) {
  return providerFor(repository, providers).testConnection(repository);
}
