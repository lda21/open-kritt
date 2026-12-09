// Thin fetch wrapper around the open-kritt API.
// In dev, Vite proxies /api -> backend. In prod, VITE_API_BASE_URL can point
// directly at the backend origin.

function isLoopbackHostname(hostname) {
  const normalized = hostname?.replace(/^\[|\]$/g, '').toLowerCase();
  return (
    normalized === 'localhost' ||
    normalized?.endsWith('.localhost') ||
    normalized === '127.0.0.1' ||
    normalized === '::1'
  );
}

/**
 * Ignore loopback API overrides in the browser. They either bypass the local
 * same-origin proxy or refer to the visitor's computer for remote deployments.
 * Falling back to /api lets Vite's server-side proxy reach the backend in both
 * cases without requiring CORS.
 */
export function resolveApiBase(configuredBase, pageLocation) {
  const base = (configuredBase || '').replace(/\/$/, '');
  if (!base || !pageLocation) return base;

  try {
    const configuredUrl = new URL(base, pageLocation.origin);
    return isLoopbackHostname(configuredUrl.hostname) ? '' : base;
  } catch {
    return base;
  }
}

const BASE = resolveApiBase(
  import.meta.env.VITE_API_BASE_URL,
  typeof window === 'undefined' ? undefined : window.location
);

export class ApiError extends Error {
  constructor(message, status, errors, data = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.errors = errors || [];
    this.code = data?.code || null;
    this.data = data;
  }
}

export function apiErrorMessages(error, { includeField = true } = {}) {
  const details = Array.isArray(error?.errors)
    ? error.errors
        .map((item) => {
          const message = typeof item?.message === 'string' ? item.message.trim() : '';
          if (!message) return '';
          const field = typeof item?.field === 'string' ? item.field.trim() : '';
          return includeField && field ? `${field}: ${message}` : message;
        })
        .filter(Boolean)
    : [];
  if (details.length) return details;
  return [error?.message || 'Request failed.'];
}

async function request(path, options = {}) {
  const res = await fetch(`${BASE}/api${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  if (res.status === 204) return null;
  let data = null;
  try {
    data = await res.json();
  } catch {
    /* no body */
  }
  if (!res.ok) {
    throw new ApiError(data?.error || `Request failed (${res.status})`, res.status, data?.errors, data);
  }
  return data;
}

function safeAttachmentFilename(value, fallback) {
  const filename = [...`${value || ''}`]
    .filter((character) => {
      const code = character.charCodeAt(0);
      return code > 31 && code !== 127;
    })
    .join('')
    .split(/[\\/]/)
    .pop()
    .trim();
  return filename || fallback;
}

export function attachmentFilename(contentDisposition, fallback = 'download.zip') {
  const header = `${contentDisposition || ''}`;
  const encoded = header.match(/filename\*\s*=\s*UTF-8''([^;]+)/i)?.[1];
  if (encoded) {
    try {
      return safeAttachmentFilename(decodeURIComponent(encoded.trim()), fallback);
    } catch {
      // Fall through to the plain filename parameter.
    }
  }
  const quoted = header.match(/filename\s*=\s*"((?:[^"\\]|\\.)*)"/i)?.[1];
  if (quoted) return safeAttachmentFilename(quoted.replace(/\\(["\\])/g, '$1'), fallback);
  const plain = header.match(/filename\s*=\s*([^;]+)/i)?.[1];
  return safeAttachmentFilename(plain?.trim(), fallback);
}

async function download(path, fallbackFilename) {
  const res = await fetch(`${BASE}/api${path}`, { cache: 'no-store' });
  if (!res.ok) {
    let data = null;
    try {
      data = await res.json();
    } catch {
      /* no JSON error body */
    }
    throw new ApiError(data?.error || `Request failed (${res.status})`, res.status, data?.errors);
  }
  return {
    blob: await res.blob(),
    filename: attachmentFilename(res.headers.get('Content-Disposition'), fallbackFilename),
  };
}

// Query string for the audit-event endpoints; empty values are left out.
export function auditQuery({ event, cursor, limit, order } = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries({ event, cursor, limit, order })) {
    if (value !== undefined && value !== null && value !== '') params.set(key, String(value));
  }
  return params.toString();
}

export const api = {
  // overview
  overview: () => request('/overview'),
  // non-secret engine runtime settings
  settings: () => request('/settings'),
  updateSettings: (body) => request('/settings', { method: 'PATCH', body }),
  // live engine concurrency, bottleneck and estimates (sanitized, read-only)
  operations: () => request('/operations'),
  // workflows
  workflows: () => request('/workflows'),
  workflow: (id) => request(`/workflows/${id}`),
  createWorkflow: (body) => request('/workflows', { method: 'POST', body }),
  updateWorkflow: (id, body) => request(`/workflows/${id}`, { method: 'PUT', body }),
  deleteWorkflow: (id) => request(`/workflows/${id}`, { method: 'DELETE' }),
  // steps
  steps: () => request('/steps'),
  // scans
  scans: (status) => request(`/scans${status && status !== 'all' ? `?status=${status}` : ''}`),
  scanPage: ({ status = 'all', page = 1, pageSize = 6 } = {}) => {
    const params = new URLSearchParams({ page: String(page), pageSize: String(pageSize) });
    if (status && status !== 'all') params.set('status', status);
    return request(`/scans?${params}`);
  },
  scan: (id) => request(`/scans/${id}`),
  scanVulnerabilities: (id) => request(`/scans/${id}/vulnerabilities`),
  exportScanFindings: (id) => download(`/scans/${id}/export`, `scan-${id}-findings.zip`),
  createScan: (body) => request('/scans', { method: 'POST', body }),
  // remote repository branches/tags and ref -> commit resolution
  listRepositoryRefs: (repository) => request('/repositories/refs', { method: 'POST', body: { repository } }),
  resolveRepositoryRef: (repository, ref, kind) =>
    request('/repositories/resolve-ref', { method: 'POST', body: { repository, ref, ...(kind ? { kind } : {}) } }),
  testRepositoryConnection: (repository) =>
    request('/repositories/test-connection', { method: 'POST', body: { repository } }),
  // security assessments
  createAssessment: (body) => request('/assessments', { method: 'POST', body }),
  launchAssessment: (body) => request('/assessments/launch', { method: 'POST', body }),
  assessmentAction: (id, action, scanId) =>
    request(`/assessments/${encodeURIComponent(id)}/actions`, {
      method: 'POST',
      body: { action, ...(scanId ? { scanId } : {}) },
    }),
  relaunchAssessment: (id, body = {}) =>
    request(`/assessments/${encodeURIComponent(id)}/relaunch`, { method: 'POST', body }),
  // fold the findings the member scans gained into a completed assessment: {jobLimit?}
  refreshAssessment: (id, body = {}) =>
    request(`/assessments/${encodeURIComponent(id)}/refresh`, { method: 'POST', body }),
  // second opinions: preview counts first, then create with confirmCount (see backend assessmentVerifications.js)
  previewVerificationRun: (id, body) =>
    request(`/assessments/${encodeURIComponent(id)}/verification-runs/preview`, { method: 'POST', body }),
  createVerificationRun: (id, body) =>
    request(`/assessments/${encodeURIComponent(id)}/verification-runs`, { method: 'POST', body }),
  verificationRuns: (id) => request(`/assessments/${encodeURIComponent(id)}/verification-runs`),
  verificationRunAction: (id, runId, action) =>
    request(`/assessments/${encodeURIComponent(id)}/verification-runs/${encodeURIComponent(runId)}/actions`, {
      method: 'POST',
      body: { action },
    }),
  findingVerifications: (id, params = {}) =>
    request(
      `/assessments/${encodeURIComponent(id)}/verifications?${new URLSearchParams(
        Object.entries(params).filter(([, value]) => value !== undefined && value !== null && value !== '')
      )}`
    ),
  addAssessmentToolRun: (id, body) =>
    request(`/assessments/${encodeURIComponent(id)}/tool-runs`, { method: 'POST', body }),
  assessments: ({ page = 1, pageSize = 12 } = {}) =>
    request(`/assessments?${new URLSearchParams({ page: String(page), pageSize: String(pageSize) })}`),
  assessment: (id) => request(`/assessments/${encodeURIComponent(id)}`),
  assessmentReport: (id) => request(`/assessments/${encodeURIComponent(id)}/report`),
  // engine job audit trail (read-only, keyset-paginated): { items, nextCursor }
  assessmentAuditEvents: (id, params = {}) =>
    request(`/assessments/${encodeURIComponent(id)}/audit-events?${auditQuery(params)}`),
  scanAuditEvents: (id, params = {}) => request(`/scans/${encodeURIComponent(id)}/audit-events?${auditQuery(params)}`),
  downloadAssessmentReportMarkdown: (id) =>
    download(`/assessments/${encodeURIComponent(id)}/report?format=markdown`, `assessment-${id}-report.md`),
  updateScan: (id, body) => request(`/scans/${id}`, { method: 'PATCH', body }),
  // scans cut by their job limit: estimate, then continue only the units never started
  scanContinuation: (id) => request(`/scans/${encodeURIComponent(id)}/continuation`),
  // body: {jobLimit} (a new limit) or {runToCompletion: true, maxJobs} (until no work remains, hard cap)
  continueScan: (id, body) => request(`/scans/${encodeURIComponent(id)}/continue`, { method: 'POST', body }),
  // units a scan gave up on after their retries: preview, then run them again (never refused units)
  scanFailedUnits: (id) => request(`/scans/${encodeURIComponent(id)}/failed-units`),
  retryFailedUnits: (id, body = {}) =>
    request(`/scans/${encodeURIComponent(id)}/retry-failed-units`, { method: 'POST', body }),
  // model providers currently configured for the engine
  modelProviders: () => request('/model-providers'),
  // configured providers and their selectable model catalogs
  modelCatalog: () => request('/model-catalog'),
  // provider accounts, provider login sessions, and the managed OpenRouter key
  accounts: (refresh = false) => request(`/accounts${refresh ? '?refresh=1' : ''}`, { cache: 'no-store' }),
  accountSummary: () => request('/accounts/summary', { cache: 'no-store' }),
  accountProvider: (provider, refresh = false) =>
    request(`/accounts/provider/${encodeURIComponent(provider)}${refresh ? '?refresh=1' : ''}`, {
      cache: 'no-store',
    }),
  saveProviderCredential: (provider, credential) =>
    request(`/accounts/${provider}`, { method: 'POST', body: { credential } }),
  removeProviderCredential: (provider) => request(`/accounts/${provider}`, { method: 'DELETE' }),
  removeProviderAccount: (provider, accountId) =>
    request(`/accounts/${encodeURIComponent(provider)}/account/${encodeURIComponent(accountId)}`, {
      method: 'DELETE',
    }),
  // switch a Codex/Claude login on or off for new jobs; answers with the overview
  setProviderAccountEnabled: (provider, path, enabled) =>
    request(`/accounts/${encodeURIComponent(provider)}/enabled`, { method: 'PATCH', body: { path, enabled } }),
  startCodexWeeklyUsage: (accountId) =>
    request(`/accounts/codex/account/${encodeURIComponent(accountId)}/start-weekly`, { method: 'POST' }),
  useCodexManualReset: (accountId) =>
    request(`/accounts/codex/account/${encodeURIComponent(accountId)}/reset`, {
      method: 'POST',
      body: { confirm: 'use-reset' },
    }),
  startProviderLogin: (provider, accountId = null) =>
    request(`/accounts/${provider}/login`, {
      method: 'POST',
      ...(accountId ? { body: { accountId } } : {}),
    }),
  providerLogin: (sessionId) => request(`/accounts/login/${sessionId}`, { cache: 'no-store' }),
  submitProviderLoginCode: (sessionId, code) =>
    request(`/accounts/login/${sessionId}/input`, { method: 'POST', body: { code } }),
  cancelProviderLogin: (sessionId) => request(`/accounts/login/${sessionId}`, { method: 'DELETE' }),
  // AI-authored workflow and post-script drafts
  createGeneration: (body) => request('/generations', { method: 'POST', body }),
  generation: (id) => request(`/generations/${id}`),
  updateScanStatus: (id, status) => request(`/scans/${id}`, { method: 'PATCH', body: { status } }),
  resumeScan: (id) => request(`/scans/${id}`, { method: 'PATCH', body: { status: 'pending' } }),
  deleteScan: (id) => request(`/scans/${id}`, { method: 'DELETE' }),
  // vulnerabilities
  vulnerability: (id) => request(`/vulnerabilities/${id}`),
  updateVulnerability: (id, body) => request(`/vulnerabilities/${id}`, { method: 'PATCH', body }),
  // Azure DevOps token (write-only) and repository allowlist
  azureDevOpsSettings: () => request('/settings/azure-devops', { cache: 'no-store' }),
  saveAzureDevOpsSettings: (body) => request('/settings/azure-devops', { method: 'PUT', body }),
  removeAzureDevOpsCredential: () => request('/settings/azure-devops', { method: 'DELETE' }),
  // local repos available to scan
  localRepos: () => request('/local-repos'),
  localRepoStats: (name, options) => request(`/local-repos/${encodeURIComponent(name)}/stats`, options),
  // post-scripts
  postScripts: () => request('/post-scripts'),
  postScript: (id) => request(`/post-scripts/${id}`),
  createPostScript: (body) => request('/post-scripts', { method: 'POST', body }),
  updatePostScript: (id, body) => request(`/post-scripts/${id}`, { method: 'PUT', body }),
  deletePostScript: (id) => request(`/post-scripts/${id}`, { method: 'DELETE' }),
  // agent skills
  agentSkills: () => request('/agent-skills'),
  agentSkill: (id) => request(`/agent-skills/${id}`),
  createAgentSkill: (body) => request('/agent-skills', { method: 'POST', body }),
  updateAgentSkill: (id, body) => request(`/agent-skills/${id}`, { method: 'PUT', body }),
  deleteAgentSkill: (id) => request(`/agent-skills/${id}`, { method: 'DELETE' }),
  // severity rankers
  severityRankers: () => request('/severity-rankers'),
  severityRanker: (id) => request(`/severity-rankers/${id}`),
  createSeverityRanker: (body) => request('/severity-rankers', { method: 'POST', body }),
  updateSeverityRanker: (id, body) => request(`/severity-rankers/${id}`, { method: 'PUT', body }),
  deleteSeverityRanker: (id) => request(`/severity-rankers/${id}`, { method: 'DELETE' }),
};
