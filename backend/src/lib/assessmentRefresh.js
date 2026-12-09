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
