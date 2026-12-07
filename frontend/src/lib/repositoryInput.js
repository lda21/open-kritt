// Repository input helpers shared by the scan and assessment forms.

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

export function isValidRemoteRepo(input) {
  return GITHUB_REPO_RE.test(normalizeGithubRepo(input));
}

export function formatRemoteRepoInput(input) {
  return isValidRemoteRepo(input) ? normalizeGithubRepo(input) : input;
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
