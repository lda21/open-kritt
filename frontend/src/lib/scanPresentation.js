import { DEFAULT_RANKER_MODE, rankerModeOf } from './severityRankerMode.js';

// The built-in workflow preselected for a new scan. Other built-ins are installed
// later on upgraded deployments and would otherwise win by list order.
export const PREFERRED_DEFAULT_WORKFLOW_NAME = 'external-flow-analysis';

export function defaultWorkflowId(workflows, requestedId = '') {
  const items = Array.isArray(workflows) ? workflows : [];
  if (requestedId && items.some((workflow) => workflow.id === requestedId)) return requestedId;
  const defaults = items.filter((workflow) => workflow.isDefault);
  const preferred = defaults.find((workflow) => workflow.name === PREFERRED_DEFAULT_WORKFLOW_NAME);
  return (preferred || defaults[0])?.id || '';
}

// Preselect the bundled bug bounty rankers only: the bundled neutral ranker is
// opt-in, and rankers of different modes cannot be combined on one scan.
export function defaultRankerIds(rankers, currentIds = []) {
  if (Array.isArray(currentIds) && currentIds.length) return currentIds;
  return (Array.isArray(rankers) ? rankers : [])
    .filter((ranker) => ranker.isDefault && rankerModeOf(ranker) === DEFAULT_RANKER_MODE)
    .map((ranker) => ranker.id);
}

const DELETABLE_SCAN_STATUSES = new Set(['paused', 'failed', 'stopped', 'completed']);

export function isScanDeletable(status) {
  return DELETABLE_SCAN_STATUSES.has(status);
}

function resultSources(vulnerability) {
  const sources = [];
  const primary = vulnerability?.postScriptAnswer;
  if (primary && typeof primary === 'object' && Object.keys(primary).length) sources.push(primary);
  for (const enrichment of vulnerability?.enrichments || []) {
    const result = enrichment?.result;
    if (result && typeof result === 'object' && Object.keys(result).length) sources.push(result);
  }
  return sources;
}

export function postOutputSummary(vulnerability) {
  const sources = resultSources(vulnerability);
  const preferred = ['severity', 'ease_of_exploitability', 'patched', 'resource_exhaustion'];
  for (const key of preferred) {
    for (const result of sources) {
      const value = result[key];
      if (['string', 'number', 'boolean'].includes(typeof value)) return { label: key, value: String(value) };
    }
  }
  for (const result of sources) {
    for (const [key, value] of Object.entries(result)) {
      if (key.startsWith('_reserved_') || key.startsWith('_chip_')) continue;
      if (['string', 'number', 'boolean'].includes(typeof value)) return { label: key, value: String(value) };
    }
  }
  return sources.length
    ? { label: 'post-script', value: `${sources.length} output${sources.length === 1 ? '' : 's'}` }
    : null;
}

// Where a scan's code came from: "Azure DevOps", "GitHub" or "local snapshot".
export function repoSourceLabel(scan) {
  if (scan?.repoKind === 'local' || scan?.repoProvider === 'local') return 'local snapshot';
  if (scan?.repoProvider === 'azure-devops') return 'Azure DevOps';
  return 'GitHub';
}

function count(value) {
  const number = Number(value);
  return Number.isFinite(number) && number > 0 ? Math.floor(number) : 0;
}

/**
 * Failure figures of a scan status summary. A unit (job key) writes one metadata row per
 * attempt, so failed rows overstate failures: a unit that failed and completed on a retry or a
 * resume is `retried`, not failed. `failed` counts units without a completed attempt; older
 * backends without unit figures fall back to the failed attempts of the current run.
 * While rate limited, the failed attempts are shown as attempt errors.
 */
export function scanFailureFigures(summary = {}, { rateLimited = false } = {}) {
  const attempts = count(summary?.currentFailedAttempts ?? summary?.failedAttempts);
  const hasUnits = summary?.failedUnits !== undefined && summary?.failedUnits !== null;
  if (rateLimited) {
    return { failed: attempts, retried: count(summary?.retriedUnits), label: 'Attempt errors', unit: 'attempt errors' };
  }
  return {
    failed: hasUnits ? count(summary.failedUnits) : attempts,
    retried: count(summary?.retriedUnits),
    label: hasUnits ? 'Failed units' : 'Failed',
    unit: hasUnits ? 'failed units' : 'failed',
  };
}

/** Prefix of a listed scan error: from a previous run, or a failure a later attempt superseded. */
export function scanErrorContext(error) {
  if (error?.previousRun) return { muted: true, prefix: 'Previous run · ' };
  if (error?.superseded) return { muted: true, prefix: 'Retried, succeeded · ' };
  return { muted: false, prefix: '' };
}
