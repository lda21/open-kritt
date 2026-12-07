// Azure DevOps (Azure Repos, git over HTTPS) repository URLs and the
// repository allowlist that scopes the stored Azure DevOps credential.
//
// Accepted forms (https only, no credentials, query, fragment or port):
//   https://dev.azure.com/{org}/{project}/_git/{repo}
//   https://dev.azure.com/{org}/_git/{repo}                 (project named like the repo)
//   https://{org}@dev.azure.com/{org}/{project}/_git/{repo} (the user part is dropped)
//   https://{org}.visualstudio.com/{project}/_git/{repo}    (legacy host)
//   https://{org}.visualstudio.com/DefaultCollection/{project}/_git/{repo}
// Every form is stored as the canonical dev.azure.com URL, so the server only
// ever connects to dev.azure.com. The engine (engine/open_kritt_engine/azure_devops.py)
// implements the same rules; keep both in sync.

export const AZURE_DEVOPS_PROVIDER = 'azure-devops';
export const AZURE_DEVOPS_HOST = 'dev.azure.com';
export const AZURE_DEVOPS_ALLOWLIST_MAX_ENTRIES = 200;
export const AZURE_DEVOPS_CREDENTIAL_HINT = 'Set the Azure DevOps token in Settings instead of putting it in the URL.';

const MAX_URL_LENGTH = 2048;
const MAX_NAME_LENGTH = 256;
const ORG_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?$/;
const LEGACY_HOST_RE = /^([a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?)\.visualstudio\.com$/;
// Project and repository names: letters, digits, marks, spaces and a few
// punctuation characters. No path separators, '%', '#', '?', or control characters.
const NAME_RE = /^[\p{L}\p{N}\p{M}_()&'!~^@-](?:[\p{L}\p{N}\p{M} ._()&'!~^@-]*[\p{L}\p{N}\p{M}_()&'!~^@-])?$/u;
const URL_RE = /^https:\/\/(?:([^@/?#\s]*)@)?([^/?#:@\s]+)(?::([^/?#]*))?(\/[^?#]*)?(\?[^#]*)?(#.*)?$/i;

// Percent-encode everything except RFC 3986 unreserved characters. Python's
// urllib.parse.quote(value, safe="") produces the same output.
export function encodeAzureDevOpsSegment(value) {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function decodeSegment(segment) {
  try {
    return decodeURIComponent(segment).normalize('NFC');
  } catch {
    return null;
  }
}

export function isValidAzureDevOpsOrganization(value) {
  return typeof value === 'string' && ORG_RE.test(value);
}

export function isValidAzureDevOpsName(value) {
  return typeof value === 'string' && value.length <= MAX_NAME_LENGTH && NAME_RE.test(value);
}

// True when the input is meant as an Azure DevOps URL (so it gets Azure DevOps
// validation messages instead of GitHub ones), including lookalikes we reject.
export function looksLikeAzureDevOpsUrl(input) {
  const raw = `${input ?? ''}`.trim().toLowerCase();
  return /dev\.azure\.com|\.visualstudio\.com/.test(raw);
}

function fail(message) {
  return { ok: false, message };
}

export function parseAzureDevOpsUrl(input) {
  const raw = `${input ?? ''}`.trim();
  if (!raw) return fail('A repository URL is required.');
  if (raw.length > MAX_URL_LENGTH) return fail('The repository URL is too long.');
  if (/[\p{Cc}\\]/u.test(raw)) return fail('The repository URL contains invalid characters.');
  if (!/^https:\/\//i.test(raw)) return fail('Use an https:// Azure DevOps URL.');
  const match = URL_RE.exec(raw);
  if (!match) return fail('Use https://dev.azure.com/{organization}/{project}/_git/{repository}.');
  const [, userInfo, rawHost, port, rawPath = '', query, fragment] = match;
  if (query !== undefined || fragment !== undefined)
    return fail('Remove the query string or fragment from the repository URL.');
  if (port !== undefined) return fail('Remove the port from the repository URL.');
  const host = rawHost.toLowerCase();
  let org;
  let segments = rawPath.split('/').slice(1);
  if (segments.length && segments[segments.length - 1] === '') segments = segments.slice(0, -1);
  if (segments.some((segment) => segment === '')) return fail('The repository URL path is malformed.');
  const decoded = segments.map(decodeSegment);
  if (decoded.some((segment) => segment === null)) return fail('The repository URL has invalid percent-encoding.');
  if (decoded.some((segment) => segment === '.' || segment === '..' || /[/\\]/.test(segment)))
    return fail('The repository URL must not contain path traversal.');

  if (host === AZURE_DEVOPS_HOST) {
    org = decoded.shift();
  } else {
    const legacy = LEGACY_HOST_RE.exec(host);
    if (!legacy) return fail('Azure DevOps URLs must use dev.azure.com or {organization}.visualstudio.com.');
    org = legacy[1];
    if (decoded.length === 4 && decoded[0].toLowerCase() === 'defaultcollection') decoded.shift();
  }
  if (userInfo !== undefined) {
    // https://{org}@dev.azure.com/... is the clone URL Azure DevOps shows. Any
    // other user part (or a password) may be a credential: refuse it.
    if (userInfo.includes(':') || decodeSegment(userInfo)?.toLowerCase() !== `${org || ''}`.toLowerCase())
      return fail(`Remove credentials from the repository URL. ${AZURE_DEVOPS_CREDENTIAL_HINT}`);
  }
  if (!isValidAzureDevOpsOrganization(org)) return fail('The Azure DevOps organization name is invalid.');

  let project;
  let repo;
  if (decoded.length === 3 && decoded[1] === '_git') [project, , repo] = decoded;
  else if (decoded.length === 2 && decoded[0] === '_git') [, repo] = decoded;
  else return fail('Use https://dev.azure.com/{organization}/{project}/_git/{repository}.');
  if (project === undefined) project = repo;
  if (!isValidAzureDevOpsName(project)) return fail('The Azure DevOps project name is invalid.');
  if (!isValidAzureDevOpsName(repo)) return fail('The Azure DevOps repository name is invalid.');

  const canonicalUrl = `https://${AZURE_DEVOPS_HOST}/${encodeAzureDevOpsSegment(org)}/${encodeAzureDevOpsSegment(
    project
  )}/_git/${encodeAzureDevOpsSegment(repo)}`;
  return { ok: true, organization: org, project, repository: repo, canonicalUrl, display: `${org}/${project}/${repo}` };
}

export function normalizeAzureDevOpsUrl(input) {
  const parsed = parseAzureDevOpsUrl(input);
  return parsed.ok ? parsed.canonicalUrl : `${input ?? ''}`.trim();
}

export function isAzureDevOpsRepository(input) {
  return parseAzureDevOpsUrl(input).ok;
}

// "org/project/repo" for display (decoded names), or null.
export function azureDevOpsDisplayName(input) {
  const parsed = parseAzureDevOpsUrl(input);
  return parsed.ok ? parsed.display : null;
}

// ---------------------------------------------------------------- allowlist

function foldName(value) {
  return value.normalize('NFC').toLowerCase();
}

// Parse one allowlist entry: exactly "org/project/repo", or "org/project/*"
// when the operator types the wildcard explicitly. Names may be percent-encoded.
export function parseAllowlistEntry(input) {
  const raw = `${input ?? ''}`.trim();
  if (!raw) return fail('Empty allowlist entry.');
  if (raw.length > 3 * MAX_NAME_LENGTH + 2 || /[\p{Cc}\\?#]/u.test(raw) || raw.includes('://'))
    return fail(`"${raw.slice(0, 80)}": use organization/project/repository.`);
  const parts = raw.split('/');
  if (parts.length !== 3) return fail(`"${raw.slice(0, 80)}": use organization/project/repository.`);
  const [org, project, repo] = parts.map((part) => decodeSegment(part.trim()));
  if (!isValidAzureDevOpsOrganization(org)) return fail(`"${raw.slice(0, 80)}": the organization name is invalid.`);
  if (!isValidAzureDevOpsName(project)) return fail(`"${raw.slice(0, 80)}": the project name is invalid.`);
  if (repo !== '*' && !isValidAzureDevOpsName(repo))
    return fail(`"${raw.slice(0, 80)}": the repository name is invalid (use * only for a whole project).`);
  return { ok: true, organization: org, project, repository: repo, entry: `${org}/${project}/${repo}` };
}

export function normalizeAllowlist(input) {
  const values = Array.isArray(input)
    ? input
    : typeof input === 'string'
      ? input.split(/\r?\n/)
      : input == null
        ? []
        : null;
  if (values === null) return { ok: false, errors: ['The allowlist must be a list of repositories.'] };
  const errors = [];
  const entries = [];
  const seen = new Set();
  for (const value of values) {
    if (typeof value !== 'string') {
      errors.push('Allowlist entries must be text.');
      continue;
    }
    if (!value.trim()) continue;
    const parsed = parseAllowlistEntry(value);
    if (!parsed.ok) {
      errors.push(parsed.message);
      continue;
    }
    const key = foldName(parsed.entry);
    if (seen.has(key)) continue;
    seen.add(key);
    entries.push(parsed.entry);
  }
  if (entries.length > AZURE_DEVOPS_ALLOWLIST_MAX_ENTRIES)
    errors.push(`At most ${AZURE_DEVOPS_ALLOWLIST_MAX_ENTRIES} allowlist entries are supported.`);
  return errors.length ? { ok: false, errors } : { ok: true, entries };
}

// Is this repository URL covered by the allowlist? Names compare
// case-insensitively (Azure DevOps names are case-insensitive) after decoding.
export function isRepositoryAllowed(repositoryUrl, allowlist) {
  const parsed = parseAzureDevOpsUrl(repositoryUrl);
  if (!parsed.ok || !Array.isArray(allowlist)) return false;
  const org = foldName(parsed.organization);
  const project = foldName(parsed.project);
  const repo = foldName(parsed.repository);
  return allowlist.some((value) => {
    const entry = parseAllowlistEntry(value);
    if (!entry.ok) return false;
    if (foldName(entry.organization) !== org || foldName(entry.project) !== project) return false;
    return entry.repository === '*' || foldName(entry.repository) === repo;
  });
}
