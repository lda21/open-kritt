// The Azure DevOps Personal Access Token and the repository allowlist it is
// scoped to. The token is encrypted at rest (see secretBox.js) in
// workflows.repository_credentials and is never returned by any API: callers
// outside the ingestion code only see `configured` and the allowlist.

import { prisma } from '../db.js';
import { AZURE_DEVOPS_PROVIDER, isRepositoryAllowed, normalizeAllowlist } from './azureDevOps.js';
import { decryptSecret, encryptSecret, loadSecretKey, REPOSITORY_CREDENTIAL_KEY_PATH } from './secretBox.js';
import { ValidationError } from './validation.js';

// Binds a ciphertext to its purpose; the engine uses the same value.
export const AZURE_DEVOPS_CREDENTIAL_AAD = 'open-kritt/repository-credential/azure-devops/v1';
const TOKEN_RE = /^[A-Za-z0-9._~+/=-]{20,1024}$/;

export class RepositoryCredentialError extends Error {
  constructor(message, code, status = 400) {
    super(message);
    this.name = 'RepositoryCredentialError';
    this.code = code;
    this.status = status;
  }
}

export function prismaCredentialStore(client = prisma) {
  return {
    get: (provider) => client.repositoryCredential.findUnique({ where: { provider } }),
    put: (provider, data) =>
      client.repositoryCredential.upsert({
        where: { provider },
        create: { provider, ...data },
        update: { ...data, updatedAt: new Date() },
      }),
    updateAllowlist: (provider, allowlist) =>
      client.repositoryCredential.update({ where: { provider }, data: { allowlist, updatedAt: new Date() } }),
    remove: (provider) => client.repositoryCredential.deleteMany({ where: { provider } }),
  };
}

function defaults(options = {}) {
  return {
    store: options.store || prismaCredentialStore(),
    keyPath: options.keyPath || REPOSITORY_CREDENTIAL_KEY_PATH,
  };
}

function validatedAllowlist(allowlist) {
  const result = normalizeAllowlist(allowlist);
  if (!result.ok) throw new ValidationError(result.errors.map((message) => ({ field: 'allowlist', message })));
  return result.entries;
}

function storedAllowlist(row) {
  return Array.isArray(row?.allowlist) ? row.allowlist.filter((entry) => typeof entry === 'string') : [];
}

export function validateAzureDevOpsToken(token) {
  if (typeof token !== 'string' || !token.trim()) return 'Enter a Personal Access Token.';
  if (!TOKEN_RE.test(token.trim())) return 'The token must be a single line of 20 to 1024 token characters.';
  return null;
}

// Save (or replace) the token, with the allowlist it may be used for.
export async function saveAzureDevOpsCredential({ token, allowlist } = {}, options = {}) {
  const { store, keyPath } = defaults(options);
  const tokenError = validateAzureDevOpsToken(token);
  if (tokenError) throw new ValidationError([{ field: 'token', message: tokenError }]);
  const entries = validatedAllowlist(allowlist);
  if (!entries.length) {
    throw new ValidationError([
      { field: 'allowlist', message: 'List at least one organization/project/repository the token may be used for.' },
    ]);
  }
  const key = await loadSecretKey({ keyPath, create: true });
  const sealed = encryptSecret(token.trim(), key, AZURE_DEVOPS_CREDENTIAL_AAD);
  await store.put(AZURE_DEVOPS_PROVIDER, { ...sealed, allowlist: entries });
  return azureDevOpsCredentialStatus(options);
}

export async function updateAzureDevOpsAllowlist(allowlist, options = {}) {
  const { store } = defaults(options);
  const entries = validatedAllowlist(allowlist);
  if (!(await store.get(AZURE_DEVOPS_PROVIDER))) {
    throw new RepositoryCredentialError('Save an Azure DevOps token first.', 'azure_devops_token_missing', 409);
  }
  await store.updateAllowlist(AZURE_DEVOPS_PROVIDER, entries);
  return azureDevOpsCredentialStatus(options);
}

export async function removeAzureDevOpsCredential(options = {}) {
  const { store } = defaults(options);
  await store.remove(AZURE_DEVOPS_PROVIDER);
  return azureDevOpsCredentialStatus(options);
}

// Public status: never includes the token or any part of it.
export async function azureDevOpsCredentialStatus(options = {}) {
  const { store } = defaults(options);
  const row = await store.get(AZURE_DEVOPS_PROVIDER);
  return {
    provider: AZURE_DEVOPS_PROVIDER,
    configured: Boolean(row),
    allowlist: storedAllowlist(row),
    updatedAt: row?.updatedAt ?? null,
  };
}

// Ingestion only: the decrypted token for one repository URL, after the
// allowlist check. Fails closed with a clear message.
export async function azureDevOpsTokenForRepository(repositoryUrl, options = {}) {
  const { store, keyPath } = defaults(options);
  const row = await store.get(AZURE_DEVOPS_PROVIDER);
  if (!row) {
    throw new RepositoryCredentialError(
      'No Azure DevOps token is configured. Add one in Settings → Azure DevOps.',
      'azure_devops_token_missing',
      409
    );
  }
  if (!isRepositoryAllowed(repositoryUrl, storedAllowlist(row))) {
    throw new RepositoryCredentialError(
      'This repository is not on the Azure DevOps allowlist. Add organization/project/repository in Settings → Azure DevOps.',
      'azure_devops_repository_not_allowed',
      403
    );
  }
  let key;
  try {
    key = await loadSecretKey({ keyPath, create: false });
  } catch (error) {
    throw new RepositoryCredentialError(error.message, error.code || 'credential_key_error', 500);
  }
  try {
    return decryptSecret(row, key, AZURE_DEVOPS_CREDENTIAL_AAD);
  } catch (error) {
    throw new RepositoryCredentialError(error.message, error.code || 'credential_undecryptable', 500);
  }
}
