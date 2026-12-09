// Presentation of job-limit cuts: scans that ran out of jobs (and how to continue them)
// and assessment refreshes. The server decides; these helpers only word and pre-fill.

const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;

/** Banner for a scan whose job limit cut its analysis, or null. Uses scan.jobLimitOutcome. */
export function scanJobLimitNotice(scan) {
  const outcome = scan?.jobLimitOutcome;
  if (!outcome?.reached) return null;
  const steps = (outcome.notStartedBySteps ?? [])
    .map((entry) => `${entry.count} ${entry.stepName || 'unnamed step'}`)
    .join(', ');
  const cut =
    `This scan reached its ${outcome.limit ?? '?'}-job limit after starting ${outcome.used ?? '?'} jobs. ` +
    `${plural(outcome.notStarted ?? 0, 'unit')} ${outcome.notStarted === 1 ? 'was' : 'were'} not started` +
    (steps ? ` (${steps})` : '') +
    '; findings do not cover them.';
  const next = outcome.continuable
    ? ' Continue the scan to run only those units; completed work is not repeated.'
    : scan.status === 'stopped'
      ? ' Increase or remove the limit in Run config, then resume.'
      : '';
  return { text: cut + next, continuable: Boolean(outcome.continuable), notStarted: outcome.notStarted ?? 0 };
}

/**
 * The job limit to suggest for a continuation: the jobs already started plus the estimate
 * (or the un-started count when nothing better is known), rounded up to a multiple of 50.
 */
export function suggestedContinuationLimit(outcome, estimate) {
  const used = Number(outcome?.used) || 0;
  const extra = Math.max(Number(estimate?.estimatedJobs) || 0, Number(outcome?.notStarted) || 0, 1);
  return Math.ceil((used + extra) / 50) * 50;
}

/**
 * A hard cap to suggest for running a continuation to completion: room for several times the
 * estimate (fan-out found at runtime makes estimates low), rounded up to a multiple of 100.
 */
export function suggestedRunToCompletionCap(outcome, estimate) {
  const used = Number(outcome?.used) || 0;
  const extra = Math.max(Number(estimate?.estimatedJobs) || 0, Number(outcome?.notStarted) || 0, 1);
  return Math.ceil((used + Math.max(extra * 3, 100)) / 100) * 100;
}

/** Wording for a continuation estimate; says plainly when the remaining work is not known. */
export function continuationEstimateText(estimate) {
  if (!estimate) return null;
  const remaining = estimate.remainingWork ?? (estimate.unknown ? 'unknown' : 'estimated');
  if (remaining === 'known') {
    return `${estimate.estimatedJobs} more analysis jobs: the units left unstarted lead to no further units.`;
  }
  if (remaining === 'unknown') {
    return (
      `Remaining work is unknown: at least ${estimate.lowerBound} more analysis jobs. Some steps have produced no ` +
      'results yet and units discover further units as they run, so a job limit is a guess; running to ' +
      'completion with a hard cap avoids continuing again.'
    );
  }
  return (
    `About ${estimate.estimatedJobs} more analysis jobs (at least ${estimate.lowerBound}), extrapolated from the ` +
    'results per job so far. Units discover further units as they run, so this can be low: if the new limit is ' +
    'reached again, the scan stops at it and can be continued again, or run to completion with a hard cap.'
  );
}

/**
 * Whether to offer "Retry failed units": a completed or stopped scan that lists units it gave up on
 * after their retries. Refused units are never retried, so they do not count.
 */
export function failedUnitRetryOffer(scan) {
  if (!['completed', 'stopped'].includes(scan?.status)) return null;
  const units = Array.isArray(scan?.incomplete_units) ? scan.incomplete_units : [];
  const failed = units.filter((unit) => unit?.status === 'failed').length;
  return failed > 0 ? { failed } : null;
}

/** Wording for the preview of a failed-unit retry. */
export function failedUnitRetryText(preview) {
  if (!preview) return null;
  const refused = preview.refused
    ? ` ${preview.refused} unit${preview.refused === 1 ? ' was' : 's were'} refused by the provider and will not be retried.`
    : '';
  if (!preview.retryable) return `No failed unit can be retried.${refused}`;
  return (
    `${preview.retryable} unit${preview.retryable === 1 ? '' : 's'} given up after their retries run again, with ` +
    `what they lead to.${refused} Completed work is not repeated.`
  );
}

/** Validate a job limit typed for a continuation; returns an error message or null. */
export function continuationLimitError(value, outcome) {
  const limit = Number(value);
  if (!Number.isSafeInteger(limit) || limit < 1) return 'Enter a whole number of jobs.';
  const used = Number(outcome?.used) || 0;
  if (limit <= used) return `The limit counts the ${used} jobs already started, so it must be above ${used}.`;
  return null;
}

/** Whether to offer "Refresh assessment", with the wording; null when the server says no refresh applies. */
export function assessmentRefreshOffer(assessment) {
  const refresh = assessment?.refresh;
  if (!refresh) return null;
  if (!refresh.available) {
    return assessment.status === 'completed' && refresh.reason ? { available: false, reason: refresh.reason } : null;
  }
  const modelJobs = Number(refresh.modelJobs) || 0;
  const current = Number(assessment.configuration?.jobLimit) || 0;
  return {
    available: true,
    newFindings: refresh.newFindings,
    modelJobs,
    currentLimit: current,
    // Room for at least one job per new finding plus a margin for ranking, dedupe and sections.
    suggestedLimit: Math.min(5000, Math.max(current, modelJobs + refresh.newFindings + 100)),
  };
}

/** Validate a job limit typed for a refresh; returns an error message or null. */
export function refreshLimitError(value, offer) {
  const limit = Number(value);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 5000) return 'Enter a whole number from 1 to 5000.';
  if (offer && limit <= offer.modelJobs) {
    return `The limit counts the ${offer.modelJobs} model jobs already run, so it must be above ${offer.modelJobs}.`;
  }
  return null;
}
