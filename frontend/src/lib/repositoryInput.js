// Repository input helpers shared by the scan and assessment forms: GitHub
// (owner/repo or URL) and Azure DevOps (dev.azure.com / visualstudio.com URL).
import { looksLikeAzureDevOpsUrl, parseAzureDevOpsUrl } from './azureDevOps.js';

const GITHUB_REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\.git)?$/;

export function normalizeGithubRepo(input) {
  const raw = (input ?? '').toString().trim();
  if (!raw) return '';
  if (GITHUB_REPO_RE.test(raw)) return raw.replace(/\.git$/, '');
  const ssh = /^git@github\.com:([^/]+)\/([^/#?]+?)(?:\.git)?$/.exec(raw);
  if (ssh) return `${ssh[1]}/${ssh[2]}`;
  try {
    const withProtocol = raw.startsWith('github.com/') ? `https://${raw}` : raw;
    const u = new URL(withProtocol);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return raw;
    if (u.hostname !== 'github.com') return raw;
    const segs = u.pathname.split('/').filter(Boolean);
    if (segs.length < 2) return raw;
    return `${segs[0]}/${segs[1].replace(/\.git$/, '')}`;
  } catch {
    return raw;
  }
}

export function isAzureDevOpsInput(input) {
  return looksLikeAzureDevOpsUrl(input);
}

export function isValidRemoteRepo(input) {
  // An Azure DevOps URL is valid when it passes the strict URL rules.
  if (looksLikeAzureDevOpsUrl(input)) return parseAzureDevOpsUrl(input).ok;
  return GITHUB_REPO_RE.test(normalizeGithubRepo(input));
}

// The repository value sent to the API: canonical Azure DevOps URL or GitHub owner/repo.
export function normalizeRemoteRepo(input) {
  if (looksLikeAzureDevOpsUrl(input)) {
    const parsed = parseAzureDevOpsUrl(input);
    return parsed.ok ? parsed.canonicalUrl : `${input ?? ''}`.trim();
  }
  return normalizeGithubRepo(input);
}

export function formatRemoteRepoInput(input) {
  return isValidRemoteRepo(input) ? normalizeRemoteRepo(input) : input;
}

export function remoteRepoError(input) {
  if (looksLikeAzureDevOpsUrl(input)) return parseAzureDevOpsUrl(input).message;
  return 'Use owner/repo, a GitHub URL or an Azure DevOps URL.';
}

/** Local repositories as SearchSelect items (id = folder name). */
export function localRepoItems(localRepos) {
  return (localRepos || []).map((r) => ({ id: r.name, ...r }));
}

export function localRepoMeta(r) {
  if (!r) return '';
  const gitRef = r.isGit ? [r.branch || 'detached', r.commit].filter(Boolean).join(' ') : '';
  return gitRef ? `${gitRef} · folder snapshot` : 'folder snapshot';
}
