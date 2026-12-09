// Refresh of a completed assessment (POST /api/assessments/:id/refresh).
//
// After a member scan gained findings (for example a scan continued past its job limit), a
// refresh collects the findings the assessment does not hold yet, de-duplicates them against
// the canonical findings it already has, validates and ranks only the new canonical findings,
// re-assesses only the ASVS sections they map to and regenerates the report. Earlier verdicts,
// ranks and section results are kept; no earlier model job runs again.
//
// The request appends a round to configuration.refreshes and returns the assessment to
// `pending` at its `collect` stage; the engine plans each stage for the round (see
// engine/open_kritt_engine/assessments/refresh.py) and marks the round completed with the report.

import { DEFAULT_ASSESSMENT_JOB_LIMIT, MAX_ASSESSMENT_JOB_LIMIT } from './assessments.js';
import { ValidationError } from './validation.js';

export const REFRESHES_KEY = 'refreshes';

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function refreshRounds(configuration) {
  const value = isObject(configuration) ? configuration[REFRESHES_KEY] : null;
  return Array.isArray(value) ? value.filter(isObject) : [];
}

/** The number of the refresh round in progress (the last round, while it is `requested`), or null. */
export function activeRefreshRound(configuration) {
  const rounds = refreshRounds(configuration);
  const last = rounds[rounds.length - 1];
  if (!last || last.state !== 'requested') return null;
  const round = Number(last.round);
  return Number.isSafeInteger(round) ? round : null;
}

/**
 * Prisma filter limiting assessment jobs to the refresh round in progress (every job of a round
 * carries `target.refresh`), or an empty filter outside a round. A retry during a round must not
 * re-queue failed jobs of an earlier run: they would re-validate findings the round never targets.
 */
export function refreshRoundJobFilter(configuration) {
  const round = activeRefreshRound(configuration);
  return round === null ? {} : { target: { path: ['refresh'], equals: round } };
}

/** Validate the optional new job limit of a refresh request. */
export function validateRefreshRequest(rawBody) {
  const body = isObject(rawBody) ? rawBody : {};
  const unknown = Object.keys(body).filter((key) => !['jobLimit', 'job_limit'].includes(key));
  if (unknown.length) {
    throw new ValidationError(unknown.map((key) => ({ field: key, message: 'Only jobLimit can be given.' })));
  }
  const raw = body.jobLimit ?? body.job_limit;
  if (raw === undefined || raw === null || raw === '') return { jobLimit: null };
  const limit = Number(raw);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_ASSESSMENT_JOB_LIMIT) {
    throw new ValidationError([
      { field: 'jobLimit', message: `Job limit must be a whole number from 1 to ${MAX_ASSESSMENT_JOB_LIMIT}.` },
    ]);
  }
  return { jobLimit: limit };
}

/**
 * Whether a refresh can start now. Pure. `memberScans` are {id, status}; `newFindings` counts
 * member-scan findings the assessment does not hold; `undecided` counts member-scan findings
 * the scan has not de-duplicated yet (its post-processing is not finished).
 */
export function refreshAvailability({ assessment, memberScans = [], newFindings = 0, undecided = 0 }) {
  if (assessment.status !== 'completed') {
    return { available: false, newFindings, reason: `Only a completed assessment can be refreshed.` };
  }
  const present = new Set(memberScans.map((scan) => String(scan.id)));
  const missing = (assessment.scanIds || []).map(String).filter((id) => !present.has(id));
  if (missing.length) {
    return { available: false, newFindings, reason: `Member scan(s) #${missing.join(', #')} no longer exist.` };
  }
  const busy = memberScans.filter((scan) => scan.status !== 'completed').map((scan) => `#${scan.id} (${scan.status})`);
  if (busy.length) {
    return { available: false, newFindings, reason: `Member scan(s) ${busy.join(', ')} are not completed.` };
  }
  if (undecided > 0) {
    return {
      available: false,
      newFindings,
      reason: `${undecided} member-scan finding(s) are still being de-duplicated by their scan. Try again later.`,
    };
  }
  if (newFindings === 0) {
    return { available: false, newFindings, reason: 'The member scans have no findings the assessment lacks.' };
  }
  return { available: true, newFindings, reason: null };
}

/**
 * Decide a refresh request. Returns {kind: 'conflict', error} or {kind: 'ok', data}: the
 * configuration with the new round (and the raised job limit), status `pending`, stage `collect`.
 */
export function planAssessmentRefresh({ assessment, availability, jobLimit = null, modelJobs = 0, now = new Date() }) {
  if (!availability.available) return { kind: 'conflict', error: availability.reason };
  const configuration = isObject(assessment.configuration) ? assessment.configuration : {};
  const current = Number.isSafeInteger(configuration.job_limit)
    ? configuration.job_limit
    : DEFAULT_ASSESSMENT_JOB_LIMIT;
  const limit = jobLimit ?? current;
  if (limit <= modelJobs) {
    return {
      kind: 'conflict',
      error:
        `The assessment has used ${modelJobs} of its ${limit} model jobs. Give a job limit above ${modelJobs} ` +
        `so the ${availability.newFindings} new finding(s) can be processed.`,
    };
  }
  const rounds = refreshRounds(configuration);
  const round = {
    round: rounds.length + 1,
    state: 'requested',
    requested_at: now.toISOString(),
    new_findings_at_request: availability.newFindings,
    model_jobs_before: modelJobs,
    job_limit_before: current,
    job_limit: limit,
  };
  return {
    kind: 'ok',
    round,
    data: {
      configuration: { ...configuration, job_limit: limit, [REFRESHES_KEY]: [...rounds, round] },
      status: 'pending',
      stage: 'collect',
      error: null,
      updatedAt: now,
    },
  };
}

// Recovery from a failed integrity check (POST /api/assessments/:id/refresh-integrity/acknowledge).
//
// A refresh round whose integrity check failed keeps the previous report and fails the assessment.
// The operator either restores the findings from a backup and retries, or acknowledges the loss:
// the acknowledgement (who, when, why and the counts acknowledged) is recorded on the round as
// configuration.refreshes[n].integrity.overridden, the round's report job runs again and the
// engine completes the round while no violation count exceeds the acknowledged counts.

export const INTEGRITY_REASON_MIN = 20;
export const INTEGRITY_REASON_MAX = 2000;
export const INTEGRITY_ACTOR_MAX = 200;
export const INTEGRITY_COUNT_KEYS = [
  'violations',
  'disappeared',
  'lost_rank',
  'lost_severity',
  'lost_impact_level',
  'changed_severity',
  'changed_impact_level',
  'changed_verdict',
  'changed_canonical',
];

/** Validate an acknowledgement: {reason, acknowledgedBy}, both typed by the operator. */
export function validateIntegrityAcknowledgement(rawBody) {
  const body = isObject(rawBody) ? rawBody : {};
  const allowed = ['reason', 'acknowledgedBy', 'acknowledged_by'];
  const errors = Object.keys(body)
    .filter((key) => !allowed.includes(key))
    .map((key) => ({ field: key, message: 'Only reason and acknowledgedBy can be given.' }));
  const reason = typeof body.reason === 'string' ? body.reason.trim() : '';
  const rawBy = body.acknowledgedBy ?? body.acknowledged_by;
  const by = typeof rawBy === 'string' ? rawBy.trim() : '';
  if (reason.length < INTEGRITY_REASON_MIN || reason.length > INTEGRITY_REASON_MAX) {
    errors.push({
      field: 'reason',
      message: `Give a reason of ${INTEGRITY_REASON_MIN} to ${INTEGRITY_REASON_MAX} characters for accepting the loss.`,
    });
  }
  if (!by || by.length > INTEGRITY_ACTOR_MAX) {
    errors.push({
      field: 'acknowledgedBy',
      message: `Name who acknowledges (1 to ${INTEGRITY_ACTOR_MAX} characters).`,
    });
  }
  if (errors.length) throw new ValidationError(errors);
  return { reason, acknowledgedBy: by };
}

/**
 * Decide an acknowledgement. Pure. Returns {kind: 'conflict', error} or {kind: 'ok', round, data}
 * where data returns the assessment to `pending` with the override recorded on the active round.
 */
export function planIntegrityAcknowledgement({ assessment, request, requestId = null, now = new Date() }) {
  const configuration = isObject(assessment.configuration) ? assessment.configuration : {};
  const round = activeRefreshRound(configuration);
  const rounds = refreshRounds(configuration);
  const entry = rounds[rounds.length - 1];
  const integrity = isObject(entry?.integrity) ? entry.integrity : null;
  if (
    round === null ||
    assessment.status !== 'failed' ||
    assessment.stage !== 'report' ||
    !integrity?.checked ||
    integrity.passed !== false
  ) {
    return {
      kind: 'conflict',
      error: 'Only an assessment whose refresh round failed its integrity check can have the failure acknowledged.',
    };
  }
  const counts = Object.fromEntries(INTEGRITY_COUNT_KEYS.map((key) => [key, Number(integrity[key]) || 0]));
  const override = {
    by: request.acknowledgedBy,
    at: now.toISOString(),
    reason: request.reason,
    request_id: requestId,
    checked_at: integrity.checked_at ?? null,
    counts,
  };
  const previous = Array.isArray(integrity.overrides) ? integrity.overrides : [];
  const updated = { ...entry, integrity: { ...integrity, overridden: override, overrides: [...previous, override] } };
  return {
    kind: 'ok',
    round,
    override,
    data: {
      configuration: { ...configuration, [REFRESHES_KEY]: [...rounds.slice(0, -1), updated] },
      status: 'pending',
      error: null,
      updatedAt: now,
    },
  };
}
