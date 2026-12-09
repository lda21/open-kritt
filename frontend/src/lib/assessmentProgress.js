// Pure helpers for the progress section of a running assessment (AssessmentDetail).
//
// Everything is derived from endpoints that already exist:
//   GET /api/assessments/:id              status, member scans (jobsStarted, jobLimit), assessment job counts
//   GET /api/scans/:id                    statusSummary (completed / running / failed job attempts)
//   GET /api/operations                   waiting (pending) jobs per scan, when the engine reports them
//   GET /api/scans/:id/audit-events       `job_finished` events (timestamps for the timeline) and
//                                         first `attempt_started` events (when jobs started)
//   GET /api/assessments/:id/audit-events the same for the assessment's own jobs
//
// The total amount of work is never known up front: scans enumerate later workflow
// depths and post-processing jobs from the results of earlier ones. Estimates here
// are therefore always about the work that is known now, and say so.

import { formatDuration, operationsModel } from './operations.js';

export const PROGRESS_POLL_MS = 20_000;
export const SPEED_WINDOW_MINUTES = 10;
export const AUDIT_PAGE_LIMIT = 500;
// Pages fetched per source and refresh; a long backfill continues on the next refresh.
export const AUDIT_MAX_PAGES_PER_REFRESH = 20;
// Audit events newer than this are fetched again on the next refresh (deduplicated by id),
// so an event committed slightly out of id order is not skipped by the cursor.
export const AUDIT_SETTLE_MS = 120_000;
// About one kept sample a minute (see addSample), so this covers well over a day.
export const MAX_BROWSER_SAMPLES = 2000;
export const SAMPLE_SPACING_MS = 60_000;
// v2: buckets also count job starts and interrupted jobs; samples carry the remaining queue.
export const STORAGE_PREFIX = 'openkritt.assessmentProgress.v2.';
export const LEGACY_STORAGE_PREFIXES = ['openkritt.assessmentProgress.v1.'];

const MINUTE = 60_000;
const ACTIVE_STATUSES = new Set(['pending', 'running', 'waiting_for_scans']);
const FINISHED_STATUSES = new Set(['completed', 'failed', 'stopped']);
const DONE_JOB_STATUSES = ['completed', 'skipped'];

const num = (value) => (typeof value === 'number' && Number.isFinite(value) ? value : null);
const int = (value) => num(value) ?? 0;
const time = (value) => {
  if (value === null || value === undefined || value === '') return null;
  const parsed = typeof value === 'number' ? value : Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
};

/** Whether the progress section should keep refreshing. */
export function isProgressActive(status) {
  return ACTIVE_STATUSES.has(status);
}

export function isProgressFinished(status) {
  return FINISHED_STATUSES.has(status);
}

// ---------------------------------------------------------------------------
// Current counts
// ---------------------------------------------------------------------------

/** Member scans that count for the assessment (left-out scans are shown but not counted). */
export function countedMembers(assessment) {
  return (Array.isArray(assessment?.members) ? assessment.members : []).filter((member) => !member.excluded);
}

/**
 * One row per member scan. `scanDetails` maps scan id -> GET /api/scans/:id,
 * `operationsRows` maps scan id -> a row of operationsModel(...).scans.
 * `waiting` is null when the engine does not report the scan's queue.
 */
export function scanProgressRows(assessment, scanDetails = {}, operationsRows = {}) {
  const members = Array.isArray(assessment?.members) ? assessment.members : [];
  return members.map((member) => {
    const detail = scanDetails[member.id] || null;
    const summary = detail?.statusSummary || null;
    const ops = operationsRows[member.id] || null;
    const status = detail?.status || member.status || null;
    const jobsStarted = int(detail?.jobsStarted ?? member.jobsStarted);
    const jobLimit = num(detail?.jobLimit ?? member.jobLimit);
    const done = summary ? int(summary.completedAttempts) : null;
    const running = summary ? int(summary.runningAttempts) : int(member.activeJobCount);
    // Units that failed and never completed; a failure a retry superseded is not a failure.
    const failed = summary ? int(summary.failedUnits ?? summary.failedAttempts) : null;
    const queued = ops ? num(ops.queued) : null;
    const terminal = ['completed', 'failed', 'stopped'].includes(status);
    // Step jobs still allowed to start under the job limit.
    const startable = jobLimit === null ? null : Math.max(0, jobLimit - jobsStarted);
    let waiting = terminal ? 0 : queued;
    if (waiting !== null && startable !== null) waiting = Math.min(waiting, startable);
    return {
      id: String(member.id),
      workflowName: detail?.workflowName || member.workflowName || null,
      status,
      excluded: Boolean(member.excluded),
      done,
      running: terminal ? 0 : running,
      failed,
      waiting,
      waitingCapped: queued !== null && waiting !== null && waiting < queued,
      jobsStarted,
      jobLimit,
      lineagePercent: num(detail?.progress ?? member.progress),
      progressLabel: detail?.progressLabel ?? member.progressLabel ?? null,
      phase: ops?.phase || null,
    };
  });
}

/** Job counts of the assessment's own stages, from GET /api/assessments/:id `counts.jobs`. */
export function assessmentJobTotals(assessment) {
  const totals = { done: 0, running: 0, waiting: 0, failed: 0, total: 0 };
  for (const stage of assessment?.counts?.jobs || []) {
    const by = stage.byStatus || {};
    totals.total += int(stage.jobs);
    totals.done += DONE_JOB_STATUSES.reduce((sum, key) => sum + int(by[key]), 0);
    totals.running += int(by.running);
    totals.waiting += int(by.pending);
    totals.failed += int(by.failed);
  }
  return totals;
}

/** Overall figures shown at the top of the section. */
export function overallProgress(assessment, rows) {
  const counted = rows.filter((row) => !row.excluded);
  const scans = {
    total: counted.length,
    done: counted.filter((row) => row.status === 'completed').length,
    failed: counted.filter((row) => ['failed', 'stopped'].includes(row.status)).length,
  };
  const engine = assessmentJobTotals(assessment);
  const active = counted.filter((row) => !['completed', 'failed', 'stopped'].includes(row.status));
  const sum = (key) => counted.reduce((total, row) => total + int(row[key]), 0);
  const jobs = {
    done: sum('done') + engine.done,
    running: sum('running') + engine.running,
    failed: sum('failed') + engine.failed,
    waiting: sum('waiting') + engine.waiting,
    // Scans whose queue the engine does not report (post-processing, not scheduled yet, engine silent).
    waitingUnknown: active.filter((row) => row.waiting === null).length,
    detailsMissing: counted.filter((row) => row.done === null).length,
  };
  return { scans, jobs, engine };
}

/** Rows of GET /api/operations keyed by scan id (empty when the engine is not reporting). */
export function operationsScanRows(response) {
  if (!response?.available) return {};
  const rows = {};
  for (const row of operationsModel(response).scans) rows[row.id] = row;
  return rows;
}

// ---------------------------------------------------------------------------
// Timeline from the job audit log
// ---------------------------------------------------------------------------

export function emptyTimeline() {
  return { buckets: {}, sources: {} };
}

/**
 * Add a batch of audit events of one source (`scan:<id>`, `assessment:<id>`, or the same with
 * `:starts` for the `attempt_started` stream) to the timeline. Per minute bucket:
 *   done / failed   `job_finished` with status completed / failed
 *   interrupted     `job_finished` with status interrupted (rate limits, stops); the job runs again
 *   started         `attempt_started` with attempt 1, i.e. a worker claimed the job and began it
 * started - interrupted therefore approximates the number of distinct jobs begun so far.
 * Events are counted once by id; the source cursor only moves past events older than
 * `settleMs`, so the most recent ones are read again and deduplicated.
 */
export function addAuditEvents(timeline, sourceKey, events, { now = Date.now(), settleMs = AUDIT_SETTLE_MS } = {}) {
  const base = timeline || emptyTimeline();
  const source = base.sources[sourceKey] || { cursor: null, recent: [] };
  const buckets = { ...base.buckets };
  const cursor = source.cursor === null ? null : BigInt(source.cursor);
  const seen = new Set(source.recent.map((entry) => entry.id));
  const recent = [...source.recent];
  for (const event of events || []) {
    if (!event || event.id === undefined || event.id === null) continue;
    const id = String(event.id);
    if (!/^\d+$/.test(id) || seen.has(id) || (cursor !== null && BigInt(id) <= cursor)) continue;
    const at = time(event.createdAt);
    if (at === null) continue;
    seen.add(id);
    recent.push({ id, at });
    const field = auditBucketField(event);
    if (!field) continue;
    const minute = String(Math.floor(at / MINUTE) * MINUTE);
    const bucket = buckets[minute] || { done: 0, failed: 0 };
    buckets[minute] = { ...bucket, [field]: int(bucket[field]) + 1 };
  }
  recent.sort((a, b) => (BigInt(a.id) < BigInt(b.id) ? -1 : BigInt(a.id) > BigInt(b.id) ? 1 : 0));
  let nextCursor = cursor;
  let keepFrom = 0;
  while (keepFrom < recent.length && recent[keepFrom].at < now - settleMs) {
    nextCursor = BigInt(recent[keepFrom].id);
    keepFrom += 1;
  }
  return {
    buckets,
    sources: {
      ...base.sources,
      [sourceKey]: {
        cursor: nextCursor === null ? null : nextCursor.toString(),
        recent: recent.slice(keepFrom),
      },
    },
  };
}

function auditBucketField(event) {
  if (event.event === 'attempt_started') return Number(event.attempt) === 1 ? 'started' : null;
  if (event.event !== 'job_finished') return null;
  const status = event.payload?.status;
  if (status === 'completed') return 'done';
  if (status === 'failed') return 'failed';
  if (status === 'interrupted') return 'interrupted';
  return null;
}

/** The id to pass as ?cursor= when reading a source again (null: from the start). */
export function auditCursor(timeline, sourceKey) {
  return timeline?.sources?.[sourceKey]?.cursor ?? null;
}

export function timelineTotals(timeline) {
  let done = 0;
  let failed = 0;
  let first = null;
  let last = null;
  for (const [minute, bucket] of Object.entries(timeline?.buckets || {})) {
    done += int(bucket.done);
    failed += int(bucket.failed);
    const at = Number(minute);
    if (first === null || at < first) first = at;
    if (last === null || at > last) last = at;
  }
  return { done, failed, first, last };
}

const NICE_BIN_MINUTES = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440];

/** Bin size (minutes) that keeps a span within about `maxPoints` points. */
export function binMinutesFor(spanMs, maxPoints = 60) {
  const minutes = Math.max(1, Math.ceil(spanMs / MINUTE));
  const wanted = minutes / maxPoints;
  return NICE_BIN_MINUTES.find((size) => size >= wanted) || NICE_BIN_MINUTES[NICE_BIN_MINUTES.length - 1];
}

/**
 * Chart series from the timeline: per bin the cumulative completed jobs at the bin's end
 * and the speed (completed jobs per minute) within the bin. The last bin is partial
 * (up to `now`) and its speed is divided by the minutes it actually covers.
 */
export function timelineSeries(timeline, { now = Date.now(), start = null, end = null, maxPoints = 60 } = {}) {
  const totals = timelineTotals(timeline);
  if (totals.first === null) return { points: [], binMinutes: null };
  const from = Math.floor((time(start) ?? totals.first) / MINUTE) * MINUTE;
  const until = Math.max(from + MINUTE, time(end) ?? now);
  const binMinutes = binMinutesFor(until - from, maxPoints);
  const binMs = binMinutes * MINUTE;
  const count = Math.max(1, Math.ceil((until - from) / binMs));
  const bins = Array.from({ length: count }, () => ({ done: 0, failed: 0 }));
  let before = 0;
  for (const [minute, bucket] of Object.entries(timeline.buckets)) {
    const at = Number(minute);
    if (at < from) {
      before += int(bucket.done);
      continue;
    }
    const index = Math.min(count - 1, Math.floor((at - from) / binMs));
    bins[index].done += int(bucket.done);
    bins[index].failed += int(bucket.failed);
  }
  let cumulative = before;
  const points = bins.map((bin, index) => {
    const binStart = from + index * binMs;
    const binEnd = Math.min(binStart + binMs, until);
    cumulative += bin.done;
    const minutes = Math.max(1, (binEnd - binStart) / MINUTE);
    return {
      at: binEnd,
      cumulative,
      done: bin.done,
      failed: bin.failed,
      perMinute: Number((bin.done / minutes).toFixed(2)),
    };
  });
  return { points, binMinutes };
}

/**
 * Completed jobs per minute over the last `windowMinutes` (whole minutes up to `now`).
 * The window is shortened to the time since the first completion, so a run that
 * started five minutes ago is not divided by ten. Null without enough data.
 */
export function recentSpeedFromTimeline(timeline, { now = Date.now(), windowMinutes = SPEED_WINDOW_MINUTES } = {}) {
  const totals = timelineTotals(timeline);
  if (totals.first === null) return null;
  const windowStart = now - windowMinutes * MINUTE;
  let completed = 0;
  for (const [minute, bucket] of Object.entries(timeline.buckets)) {
    if (Number(minute) + MINUTE > windowStart) completed += int(bucket.done);
  }
  const minutes = Math.min(windowMinutes, (now - totals.first) / MINUTE);
  if (minutes < 1) return null;
  return { perMinute: completed / minutes, completed, minutes, source: 'audit' };
}

// ---------------------------------------------------------------------------
// Fallback: samples taken by this browser while the page is open
// ---------------------------------------------------------------------------

/**
 * Append a sample {at, done, failed, remaining, partial}; unchanged consecutive values are kept
 * (they show stalls). `remaining` is the known queue (running + waiting) at that moment and
 * `partial` marks a queue that some running scan did not report.
 */
export function addSample(samples, sample, { max = MAX_BROWSER_SAMPLES, spacingMs = SAMPLE_SPACING_MS } = {}) {
  const list = Array.isArray(samples) ? samples : [];
  if (num(sample?.at) === null || num(sample?.done) === null) return list;
  const last = list[list.length - 1];
  if (last && sample.at <= last.at) return list;
  const entry = { at: sample.at, done: sample.done, failed: int(sample.failed) };
  if (num(sample.remaining) !== null) entry.remaining = sample.remaining;
  if (sample.partial) entry.partial = true;
  // The newest sample stands in for its minute until a later one is at least `spacingMs` past
  // the sample before it; so kept samples are about a minute apart and the newest is current.
  const beforeLast = list[list.length - 2];
  const base = beforeLast && last.at - beforeLast.at < spacingMs ? list.slice(0, -1) : list;
  const next = [...base, entry];
  return next.length > max ? next.slice(next.length - max) : next;
}

/** Speed from browser samples over the last window; null with less than a minute of samples. */
export function recentSpeedFromSamples(samples, { now = Date.now(), windowMinutes = SPEED_WINDOW_MINUTES } = {}) {
  const list = (samples || []).filter((sample) => sample.at <= now);
  if (list.length < 2) return null;
  const last = list[list.length - 1];
  const windowStart = now - windowMinutes * MINUTE;
  const first = list.find((sample) => sample.at >= windowStart) || list[0];
  const baseline = list.filter((sample) => sample.at <= windowStart).pop() || first;
  const minutes = (last.at - baseline.at) / MINUTE;
  if (minutes < 1) return null;
  const completed = Math.max(0, last.done - baseline.done);
  return { perMinute: completed / minutes, completed, minutes, source: 'browser' };
}

/** Chart series from browser samples (cumulative only; speed between consecutive samples). */
export function sampleSeries(samples) {
  const list = samples || [];
  return {
    points: list.map((sample, index) => {
      const previous = list[index - 1];
      const minutes = previous ? (sample.at - previous.at) / MINUTE : 0;
      return {
        at: sample.at,
        cumulative: sample.done,
        done: previous ? Math.max(0, sample.done - previous.done) : 0,
        failed: previous ? Math.max(0, int(sample.failed) - int(previous.failed)) : 0,
        perMinute:
          previous && minutes > 0 ? Number((Math.max(0, sample.done - previous.done) / minutes).toFixed(2)) : null,
      };
    }),
    binMinutes: null,
  };
}

// ---------------------------------------------------------------------------
// Estimate and duration
// ---------------------------------------------------------------------------

/**
 * How long the currently known queue (running + waiting jobs) takes at the recent speed.
 * Never a finish time: scans add jobs as they run. `kind` is one of
 *   none      nothing known is left
 *   estimate  `seconds` is set
 *   stalled   work is left but nothing finished in the window
 *   unknown   no speed yet, or the queue of a running scan is not reported
 */
export function knownQueueEstimate({ running, waiting, waitingUnknown = 0 }, speed) {
  const remaining = int(running) + int(waiting);
  const partial = waitingUnknown > 0;
  if (remaining === 0 && !partial) return { kind: 'none', remaining, seconds: null, partial };
  if (!speed) return { kind: 'unknown', remaining, seconds: null, partial };
  if (speed.perMinute <= 0) return { kind: 'stalled', remaining, seconds: null, partial };
  if (remaining === 0) return { kind: 'unknown', remaining, seconds: null, partial };
  return { kind: 'estimate', remaining, seconds: Math.round((remaining / speed.perMinute) * 60), partial };
}

/** Human text for knownQueueEstimate. Rounded on purpose; never a clock time. */
export function describeKnownQueue(estimate, speed) {
  const windowText = speed ? `${Math.round(speed.minutes)} min` : `${SPEED_WINDOW_MINUTES} min`;
  const partialNote = estimate.partial
    ? ' Some running scans do not report their queue yet, so their waiting jobs are not included.'
    : '';
  switch (estimate.kind) {
    case 'none':
      return { headline: 'No known jobs left', note: 'Scans or later assessment stages may still add jobs.' };
    case 'stalled':
      return {
        headline: 'No estimate',
        note: `No job finished in the last ${windowText}; ${estimate.remaining} known job${estimate.remaining === 1 ? '' : 's'} left.${partialNote}`,
      };
    case 'estimate':
      return {
        headline: `Known queue drains in ~${roundedDuration(estimate.seconds)}`,
        note:
          `Estimate for the ${estimate.remaining} job${estimate.remaining === 1 ? '' : 's'} known now (running + waiting) at the speed of the last ${windowText}. ` +
          `Scans generate more jobs as they run, so this is not a finish time.${partialNote}`,
      };
    default:
      return {
        headline: 'No estimate yet',
        note: estimate.partial
          ? `Waiting for a reported queue and at least a minute of completed jobs.${partialNote}`
          : 'Needs at least a minute of completed jobs.',
      };
  }
}

/** Rounded to a precision the estimate actually has. */
export function roundedDuration(seconds) {
  const value = num(seconds);
  if (value === null) return '—';
  if (value < 60) return '1 min';
  if (value < 3600) return formatDuration(Math.max(60, Math.round(value / 60) * 60));
  if (value < 6 * 3600) return formatDuration(Math.round(value / 900) * 900);
  return formatDuration(Math.round(value / 3600) * 3600);
}

/** Elapsed (active) or total (finished) duration of the assessment run, in seconds. */
export function runDuration(assessment, { now = Date.now() } = {}) {
  const start = time(assessment?.createdAt);
  if (start === null) return null;
  const finished = isProgressFinished(assessment?.status);
  const end = finished ? (time(assessment?.completedAt) ?? time(assessment?.updatedAt)) : now;
  if (end === null) return null;
  return { seconds: Math.max(0, (end - start) / 1000), finished, start, end };
}

export function formatPerMinute(perMinute) {
  const value = num(perMinute);
  if (value === null) return '—';
  if (value >= 10) return value.toFixed(0);
  if (value >= 1) return value.toFixed(1);
  return value.toFixed(2);
}

// ---------------------------------------------------------------------------
// Persistence (localStorage, per assessment)
// ---------------------------------------------------------------------------

export function storageKey(assessmentId) {
  return `${STORAGE_PREFIX}${assessmentId}`;
}

/** Stored {timeline, samples} or a fresh state when nothing (valid) is stored. */
export function parseStoredProgress(text) {
  try {
    const value = JSON.parse(text);
    if (!value || typeof value !== 'object') throw new Error('invalid');
    const timeline =
      value.timeline && typeof value.timeline.buckets === 'object' && typeof value.timeline.sources === 'object'
        ? value.timeline
        : emptyTimeline();
    const samples = Array.isArray(value.samples) ? value.samples.filter((s) => num(s?.at) !== null) : [];
    return { timeline, samples };
  } catch {
    return { timeline: emptyTimeline(), samples: [] };
  }
}
