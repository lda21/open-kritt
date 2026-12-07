// Pure helpers for the progress (burn-up) chart of a running assessment.
//
// What is known historically, and from where:
//   completed / failed   `job_finished` audit events (whole run, per minute)
//   started              first `attempt_started` audit events minus interrupted finishes: jobs a
//                        worker had begun. A job must be known before it starts, so this is a
//                        lower bound on the known scope at every moment of the run.
//   remaining (queue)    running + waiting jobs. The engine keeps no history of its waiting queue
//                        and no endpoint exposes when jobs were enqueued, so this is only known
//                        from samples this browser recorded while the page was open.
//   known scope          finished jobs + remaining queue, wherever a browser sample exists.
//
// Nothing here pretends to know the final amount of work: scans enumerate more jobs as they run.

import { operationsModel } from './operations.js';
import { SPEED_WINDOW_MINUTES, binMinutesFor } from './assessmentProgress.js';

const MINUTE = 60_000;
// A browser sample stands for its moment and up to this long after it; longer gaps stay gaps.
export const SCOPE_SAMPLE_MAX_GAP_MS = 5 * MINUTE;
export const BURNDOWN_MAX_POINTS = 120;

const num = (value) => (typeof value === 'number' && Number.isFinite(value) ? value : null);
const int = (value) => num(value) ?? 0;
const time = (value) => {
  if (value === null || value === undefined || value === '') return null;
  const parsed = typeof value === 'number' ? value : Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
};

/** Prefix sums of the timeline's minute buckets, oldest first. */
export function cumulativeBuckets(timeline) {
  const entries = Object.entries(timeline?.buckets || {})
    .map(([minute, bucket]) => [Number(minute), bucket || {}])
    .filter(([minute]) => Number.isFinite(minute))
    .sort((a, b) => a[0] - b[0]);
  const totals = { done: 0, failed: 0, started: 0, interrupted: 0 };
  return entries.map(([minute, bucket]) => {
    totals.done += int(bucket.done);
    totals.failed += int(bucket.failed);
    totals.started += int(bucket.started);
    totals.interrupted += int(bucket.interrupted);
    return { minute, ...totals };
  });
}

const ZERO = Object.freeze({ done: 0, failed: 0, started: 0, interrupted: 0 });

/** Cumulative counts of every bucket that began before `at`. */
export function countsAt(prefix, at) {
  let low = 0;
  let high = prefix.length - 1;
  let found = -1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (prefix[mid].minute < at) {
      found = mid;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  return found < 0 ? ZERO : prefix[found];
}

/** The latest sample at or before `at`, if it is no older than `maxAgeMs`. */
export function sampleAt(samples, at, maxAgeMs = SCOPE_SAMPLE_MAX_GAP_MS) {
  let low = 0;
  let high = samples.length - 1;
  let found = -1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (samples[mid].at <= at) {
      found = mid;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  if (found < 0) return null;
  const sample = samples[found];
  return at - sample.at <= maxAgeMs ? sample : null;
}

/**
 * Burndown series from the start of the run to `end` (finished) or `now`.
 * Each point: { at, completed, failed, started, scope, remaining, partial } where any value is
 * null when it is not known at that moment. The first point is the run's start.
 */
export function burndownSeries({
  timeline,
  samples = [],
  start = null,
  end = null,
  now = Date.now(),
  maxPoints = BURNDOWN_MAX_POINTS,
} = {}) {
  const prefix = cumulativeBuckets(timeline);
  const audit = prefix.length > 0;
  const list = (Array.isArray(samples) ? samples : [])
    .filter((sample) => num(sample?.at) !== null)
    .sort((a, b) => a.at - b.at);
  const hasStarts = audit && prefix[prefix.length - 1].started > 0;
  const firstData = audit ? prefix[0].minute : list.length ? list[0].at : null;
  const from = time(start) ?? firstData;
  const empty = {
    points: [],
    binMinutes: null,
    source: audit ? 'audit' : 'browser',
    from,
    until: null,
    observedFrom: null,
    hasStarts,
    partial: false,
  };
  if (from === null) return empty;
  const until = Math.max(from + MINUTE, time(end) ?? now);
  const binMinutes = binMinutesFor(until - from, maxPoints);
  const binMs = binMinutes * MINUTE;
  const maxAge = Math.max(binMs, SCOPE_SAMPLE_MAX_GAP_MS);
  const count = Math.max(1, Math.ceil((until - from) / binMs));
  const inRun = list.filter((sample) => sample.at >= from && sample.at <= until);
  const withScope = inRun.filter((sample) => num(sample.remaining) !== null);
  const points = [];
  let partial = false;
  for (let index = 0; index <= count; index += 1) {
    const at = Math.min(from + index * binMs, until);
    const sample = sampleAt(inRun, at, maxAge);
    const remaining = sample ? num(sample.remaining) : null;
    let completed = null;
    let failed = null;
    let started = null;
    let scope = null;
    if (audit) {
      const counts = countsAt(prefix, at);
      completed = counts.done;
      failed = counts.failed;
      if (hasStarts) started = Math.max(counts.started - counts.interrupted, counts.done + counts.failed);
      if (remaining !== null) {
        const then = countsAt(prefix, sample.at);
        scope = then.done + then.failed + remaining;
      }
    } else if (sample) {
      completed = int(sample.done);
      failed = int(sample.failed);
      if (remaining !== null) scope = completed + failed + remaining;
    }
    const isPartial = Boolean(sample?.partial) && remaining !== null;
    partial = partial || isPartial;
    points.push({ at, completed, failed, started, scope, remaining, partial: isPartial });
  }
  return {
    points,
    binMinutes,
    source: audit ? 'audit' : 'browser',
    from,
    until,
    observedFrom: withScope.length ? withScope[0].at : null,
    hasStarts,
    partial,
  };
}

/**
 * The known-total line as drawable pieces: `observed` runs where a browser sample exists, and
 * straight `bridge` pieces across the gaps between them (the page was closed; not observed).
 * Nothing is drawn before the first or after the last observed point.
 */
export function scopeSegments(points, key = 'scope') {
  const runs = [];
  let run = null;
  for (const point of Array.isArray(points) ? points : []) {
    const value = num(point?.[key]);
    if (value === null) {
      run = null;
      continue;
    }
    if (!run) {
      run = [];
      runs.push(run);
    }
    run.push({ at: point.at, value });
  }
  const segments = [];
  runs.forEach((items, index) => {
    if (index > 0) segments.push({ kind: 'bridge', points: [runs[index - 1].at(-1), items[0]] });
    segments.push({ kind: 'observed', points: items });
  });
  return segments;
}

/**
 * Where the work stands at a point: finished (completed + failed), the known total and the gap
 * between them. Null without a known total.
 */
export function standing(point) {
  if (!point) return null;
  const completed = num(point.completed);
  const scope = num(point.scope);
  if (completed === null || scope === null) return null;
  const finished = completed + int(point.failed);
  const total = Math.max(scope, finished);
  return { at: point.at, completed, failed: int(point.failed), finished, total, remaining: total - finished };
}

/**
 * Burn-up projection: finished jobs rising from the last point to the currently known total at
 * `perMinute` jobs a minute. Only for the work known now; null when there is nothing to project.
 */
export function projectBurnup(points, perMinute) {
  const speed = num(perMinute);
  const last = Array.isArray(points) && points.length ? standing(points[points.length - 1]) : null;
  if (!last || speed === null || speed <= 0 || last.remaining <= 0) return null;
  const minutes = last.remaining / speed;
  return {
    from: { at: last.at, value: last.finished },
    to: { at: last.at + minutes * MINUTE, value: last.total },
    minutes,
    remaining: last.remaining,
  };
}

/** The projection cut at `maxAt` (value interpolated), with `clipped` set when it was cut. */
export function clipProjection(projection, maxAt) {
  if (!projection) return null;
  if (projection.to.at <= maxAt) return { ...projection, clipped: false };
  const { from, to } = projection;
  const share = (maxAt - from.at) / (to.at - from.at);
  return { ...projection, to: { at: maxAt, value: from.value + (to.value - from.value) * share }, clipped: true };
}

/**
 * The right edge of the time axis: the end of the data, extended for the projection by at
 * most twice the elapsed time (at least 15 minutes). A projection that ends within that room
 * is shown whole; a longer one is cut at the edge, so it cannot squash the history.
 */
export function chartTimeEnd(from, until, projection) {
  if (!projection) return until;
  const room = Math.max(15 * MINUTE, 2 * (until - from));
  return Math.max(until, Math.min(projection.to.at, until + room));
}

/**
 * Vertical positions for direct labels: each wants `want` (px), they keep their order, stay at
 * least `gap` apart and inside [top, bottom]. Returns the positions in the input order.
 */
export function spreadLabels(wants, { gap = 18, top = 0, bottom = Infinity } = {}) {
  const order = wants.map((want, index) => ({ want, index })).sort((a, b) => a.want - b.want);
  const placed = order.map((item) => item.want);
  for (let index = 0; index < placed.length; index += 1) {
    placed[index] = Math.max(placed[index], top, index ? placed[index - 1] + gap : -Infinity);
  }
  for (let index = placed.length - 1; index >= 0; index -= 1) {
    placed[index] = Math.min(placed[index], bottom, index < placed.length - 1 ? placed[index + 1] - gap : Infinity);
  }
  const out = new Array(wants.length);
  order.forEach((item, index) => {
    out[item.index] = placed[index];
  });
  return out;
}

const NICE_STEPS = [1, 2, 2.5, 5, 10];

/** Round axis ticks from 0 to at least `max` (about `count` intervals). */
export function niceTicks(max, count = 5) {
  const top = Math.max(1, num(max) ?? 0);
  const rough = top / count;
  const power = 10 ** Math.floor(Math.log10(rough));
  let step = power * NICE_STEPS.find((factor) => factor * power >= rough);
  if (step < 1) step = 1;
  const ticks = [];
  for (let value = 0; value < top + step - 1e-9; value += step) ticks.push(Math.round(value * 100) / 100);
  return { max: ticks[ticks.length - 1], ticks, step };
}

const ELAPSED_STEPS_MIN = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880];

/** Tick positions (ms since start) on whole, readable elapsed durations. */
export function elapsedTicks(spanMs, count = 6) {
  const span = Math.max(MINUTE, num(spanMs) ?? 0);
  const stepMin = ELAPSED_STEPS_MIN.find((step) => span / (step * MINUTE) <= count) || ELAPSED_STEPS_MIN.at(-1);
  const ticks = [];
  for (let at = 0; at <= span + 1; at += stepMin * MINUTE) ticks.push(at);
  return ticks;
}

/** "0", "45 min", "2 h", "2 h 30" for axis labels and readouts. */
export function formatElapsed(ms) {
  const minutes = Math.round(Math.max(0, num(ms) ?? 0) / MINUTE);
  if (minutes === 0) return '0';
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  const rest = minutes - hours * 60;
  if (hours >= 48 && rest === 0) return `${Math.floor(hours / 24)} d${hours % 24 ? ` ${hours % 24} h` : ''}`;
  return rest ? `${hours} h ${String(rest).padStart(2, '0')}` : `${hours} h`;
}

/** Whole job counts with thousands grouping ("1,157"); "—" when unknown. */
export function formatCount(value) {
  const number = num(value);
  return number === null ? '—' : Math.round(number).toLocaleString('en-US');
}

// ---------------------------------------------------------------------------
// Summary figures
// ---------------------------------------------------------------------------

/** Known work now, from overallProgress(...).jobs. `partial`: some running scan's queue is unknown. */
export function knownWork(jobs) {
  const done = int(jobs?.done);
  const failed = int(jobs?.failed);
  const running = int(jobs?.running);
  const waiting = int(jobs?.waiting);
  const total = done + failed + running + waiting;
  const finished = done + failed;
  return {
    total,
    done,
    failed,
    running,
    waiting,
    remaining: running + waiting,
    finished,
    percent: total > 0 ? (100 * finished) / total : null,
    partial: int(jobs?.waitingUnknown) > 0,
  };
}

/** Completed jobs per minute over the whole run; null under a minute. */
export function averageSpeed(completed, seconds) {
  const value = num(seconds);
  if (value === null || value < 60) return null;
  return { perMinute: int(completed) / (value / 60), minutes: value / 60 };
}

/**
 * Highest completed-jobs-per-minute over any full `windowMinutes` window of the audit timeline.
 * Null when the run is shorter than one window.
 */
export function peakSpeedFromTimeline(timeline, { windowMinutes = SPEED_WINDOW_MINUTES } = {}) {
  const entries = Object.entries(timeline?.buckets || {})
    .map(([minute, bucket]) => [Number(minute), int(bucket?.done)])
    .sort((a, b) => a[0] - b[0]);
  if (!entries.length) return null;
  const first = entries[0][0];
  const last = entries[entries.length - 1][0];
  if ((last - first) / MINUTE + 1 < windowMinutes) return null;
  let best = null;
  let sum = 0;
  let tail = 0;
  for (const [minute, done] of entries) {
    sum += done;
    while (entries[tail][0] <= minute - windowMinutes * MINUTE) {
      sum -= entries[tail][1];
      tail += 1;
    }
    // Windows ending before a full window has elapsed since the first bucket are not full.
    if (minute - first < (windowMinutes - 1) * MINUTE) continue;
    if (!best || sum > best.completed) best = { completed: sum, at: minute + MINUTE };
  }
  if (!best) return null;
  return { perMinute: best.completed / windowMinutes, at: best.at, windowMinutes, source: 'audit' };
}

/** The same from browser samples: best speed over ~`windowMinutes` between two samples. */
export function peakSpeedFromSamples(samples, { windowMinutes = SPEED_WINDOW_MINUTES } = {}) {
  const list = (samples || []).filter((sample) => num(sample?.at) !== null);
  let best = null;
  let baseIndex = 0;
  for (let index = 0; index < list.length; index += 1) {
    const sample = list[index];
    while (baseIndex + 1 < index && list[baseIndex + 1].at <= sample.at - windowMinutes * MINUTE) baseIndex += 1;
    const base = list[baseIndex];
    const minutes = (sample.at - base.at) / MINUTE;
    if (minutes < windowMinutes || minutes > 2 * windowMinutes) continue;
    const perMinute = Math.max(0, int(sample.done) - int(base.done)) / minutes;
    if (!best || perMinute > best.perMinute) best = { perMinute, at: sample.at, windowMinutes, source: 'browser' };
  }
  return best;
}

/**
 * Runners working for this assessment (its member scans and its own jobs) and in the engine
 * overall, from GET /api/operations. Null when the engine is not reporting.
 */
export function runnersInUse(operations, assessment) {
  if (!operations?.available) return null;
  const model = operationsModel(operations);
  const ids = new Set(
    (Array.isArray(assessment?.members) ? assessment.members : [])
      .filter((member) => !member.excluded)
      .map((member) => String(member.id))
  );
  const scans = model.scans.filter((row) => ids.has(String(row.id)));
  const own = model.assessments.filter((row) => String(row.id) === String(assessment?.id));
  const mine = [...scans, ...own].reduce((sum, row) => sum + int(row.runners), 0);
  return { mine, engine: int(model.runners.running), target: model.runners.target, maximum: model.runners.maximum };
}

/** Rows for the remaining-by-scan table, from scanProgressRows plus the assessment's own stages. */
export function remainingRows(rows, engine) {
  const out = (rows || [])
    .filter((row) => !row.excluded)
    .map((row) => ({
      id: row.id,
      label: row.workflowName || 'workflow',
      kind: 'scan',
      status: row.status,
      done: row.done,
      failed: row.failed,
      running: row.running,
      waiting: row.waiting,
      remaining: row.waiting === null ? null : int(row.running) + int(row.waiting),
    }));
  if (engine && engine.total > 0) {
    out.push({
      id: 'assessment',
      label: 'assessment stages',
      kind: 'assessment',
      status: null,
      done: engine.done,
      failed: engine.failed,
      running: engine.running,
      waiting: engine.waiting,
      remaining: engine.running + engine.waiting,
    });
  }
  return out;
}
