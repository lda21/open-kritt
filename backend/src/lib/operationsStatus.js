// Serializer for the engine's concurrency/operations status (concurrency-status.json).
//
// The engine already leaves account identifiers and host paths out of the file, but
// this is the API boundary, so it is enforced here as well: only the known top-level
// sections are passed through, keys that name identities, credentials or file system
// locations are dropped at any depth, and string values that look like an email
// address, an absolute path or a token are replaced.

import { repoDisplayName } from './serialize.js';

export const OPERATIONS_STATUS_SECTIONS = Object.freeze([
  'timestamp',
  'interval_seconds',
  'mode',
  'host',
  'pools',
  'database_connections',
  'engine_running_units',
  'queue',
  'progress',
  'provider_accounts',
  'limits',
  'scan_work',
  'bottleneck',
  'estimates',
  'history',
]);

export const REDACTED_VALUE = '[redacted]';

const SENSITIVE_WORDS = new Set([
  'apikey',
  'authorization',
  'auth',
  'cookie',
  'credential',
  'credentials',
  'cwd',
  'dir',
  'dirs',
  'directories',
  'directory',
  'email',
  'emails',
  'file',
  'files',
  'filename',
  'home',
  'homes',
  'label',
  'labels',
  'login',
  'logins',
  'passwd',
  'password',
  'path',
  'paths',
  'secret',
  'secrets',
  'session',
  'token',
  'tokens',
  'user',
  'users',
  'username',
]);
const ACCOUNT_IDENTITY_WORDS = new Set(['id', 'name', 'email', 'label', 'home', 'key', 'source']);

function keyWords(key) {
  return String(key)
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

export function isSensitiveKey(key) {
  const words = keyWords(key);
  if (words.some((word) => SENSITIVE_WORDS.has(word))) return true;
  if (words.join('').includes('apikey')) return true;
  return words.includes('account') && words.some((word) => ACCOUNT_IDENTITY_WORDS.has(word));
}

const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
// An absolute POSIX path with at least two segments, a home-relative path, or a Windows path.
const POSIX_PATH = /(^|[\s"'(=:,])(~?\/[^\s/"']+\/[^\s"']*)/;
const WINDOWS_PATH = /\b[A-Za-z]:\\[^\s"']+/;
const TOKEN =
  /\b(sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{16,}|xox[abprs]-[A-Za-z0-9-]{8,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]+|[A-Za-z0-9+/_=-]{40,})/;

export function isSensitiveString(value) {
  return EMAIL.test(value) || POSIX_PATH.test(value) || WINDOWS_PATH.test(value) || TOKEN.test(value);
}

function sanitizeValue(value, depth) {
  if (depth > 12) return null;
  if (typeof value === 'string') return isSensitiveString(value) ? REDACTED_VALUE : value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (value === null || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.map((item) => sanitizeValue(item, depth + 1));
  if (typeof value === 'object') {
    const result = {};
    for (const [key, item] of Object.entries(value)) {
      if (isSensitiveKey(key)) continue;
      result[key] = sanitizeValue(item, depth + 1);
    }
    return result;
  }
  return null;
}

// Keep only the known sections of the engine status, minus anything identifying.
export function sanitizeOperationsStatus(status) {
  if (!status || typeof status !== 'object' || Array.isArray(status)) return {};
  const result = {};
  for (const section of OPERATIONS_STATUS_SECTIONS) {
    if (section in status) result[section] = sanitizeValue(status[section], 0);
  }
  return result;
}

export const DEFAULT_STALE_SECONDS = 600;
export const MIN_STALE_SECONDS = 30;

// A report is stale once it is older than three engine intervals (at least 30 s), or
// ten minutes when the engine did not say how often it reports.
export function staleAfterSeconds(status) {
  const interval = Number(status?.interval_seconds);
  if (!Number.isFinite(interval) || interval <= 0) return DEFAULT_STALE_SECONDS;
  return Math.max(MIN_STALE_SECONDS, Math.round(interval * 3 + 10));
}

const ID = /^\d{1,19}$/;

function idsOf(...sources) {
  const ids = new Set();
  for (const source of sources) {
    if (!source || typeof source !== 'object') continue;
    for (const key of Object.keys(source)) if (ID.test(key)) ids.add(key);
  }
  return [...ids].sort((a, b) => Number(a) - Number(b));
}

// Scan and assessment ids the status refers to.
export function referencedIds(status) {
  const estimates = status?.estimates || {};
  const queue = status?.queue || {};
  const units = status?.engine_running_units || {};
  return {
    scans: idsOf(
      estimates.scans,
      status?.scan_work,
      status?.progress?.active_scans,
      status?.progress?.scan_jobs,
      units.scans,
      queue.running_step_jobs_by_scan,
      queue.running_post_process_jobs_by_scan
    ),
    assessments: idsOf(estimates.assessments, queue.assessment_jobs, units.assessments),
  };
}

function safeText(value) {
  if (typeof value !== 'string') return null;
  return isSensitiveString(value) ? REDACTED_VALUE : value;
}

// Display names for the referenced scans and assessments. `loaders` is injected so
// the function can be tested without a database; a failing loader leaves names out.
export async function loadOperationsNames(status, loaders) {
  const { scans: scanIds, assessments: assessmentIds } = referencedIds(status);
  const names = { scans: {}, assessments: {} };
  if (scanIds.length && loaders?.scans) {
    try {
      for (const scan of await loaders.scans(scanIds)) {
        names.scans[String(scan.id)] = {
          name: safeText(repoDisplayName(scan.repoFull, scan.repoKind)),
          workflowName: safeText(scan.workflowName ?? null),
          status: safeText(scan.status ?? null),
        };
      }
    } catch {
      /* names are optional */
    }
  }
  if (assessmentIds.length && loaders?.assessments) {
    try {
      for (const assessment of await loaders.assessments(assessmentIds)) {
        names.assessments[String(assessment.id)] = {
          name: safeText(assessment.name),
          stage: safeText(assessment.stage ?? null),
          status: safeText(assessment.status ?? null),
        };
      }
    } catch {
      /* names are optional */
    }
  }
  return names;
}

export function prismaOperationsLoaders(prisma) {
  return {
    async scans(ids) {
      const rows = await prisma.scan.findMany({
        where: { id: { in: ids.map((id) => BigInt(id)) } },
        select: { id: true, repoFull: true, repoKind: true, status: true, workflowId: true },
      });
      const workflowIds = [...new Set(rows.map((row) => row.workflowId))];
      const workflows = workflowIds.length
        ? await prisma.workflow.findMany({ where: { id: { in: workflowIds } }, select: { id: true, name: true } })
        : [];
      const workflowNames = new Map(workflows.map((workflow) => [String(workflow.id), workflow.name]));
      return rows.map((row) => ({ ...row, workflowName: workflowNames.get(String(row.workflowId)) ?? null }));
    },
    async assessments(ids) {
      return prisma.securityAssessment.findMany({
        where: { id: { in: ids.map((id) => BigInt(id)) } },
        select: { id: true, name: true, stage: true, status: true },
      });
    },
  };
}
