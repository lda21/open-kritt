import { describe, expect, it } from 'vitest';

import {
  addAuditEvents,
  addSample,
  assessmentJobTotals,
  auditCursor,
  binMinutesFor,
  describeKnownQueue,
  emptyTimeline,
  isProgressActive,
  knownQueueEstimate,
  overallProgress,
  parseStoredProgress,
  recentSpeedFromSamples,
  recentSpeedFromTimeline,
  roundedDuration,
  runDuration,
  scanProgressRows,
  timelineSeries,
  timelineTotals,
} from './assessmentProgress.js';

const MIN = 60_000;
const T0 = Date.parse('2026-01-01T10:00:00Z');

const finished = (id, at, status = 'completed') => ({
  id: String(id),
  createdAt: new Date(at).toISOString(),
  event: 'job_finished',
  payload: { status },
});

function assessment(overrides = {}) {
  return {
    id: '7',
    status: 'waiting_for_scans',
    createdAt: new Date(T0).toISOString(),
    counts: { jobs: [] },
    members: [
      { id: '1', status: 'running', workflowName: 'wf-a', jobsStarted: 90, jobLimit: 100, excluded: false },
      { id: '2', status: 'completed', workflowName: 'wf-b', jobsStarted: 40, jobLimit: null, excluded: false },
      { id: '3', status: 'failed', workflowName: 'wf-c', jobsStarted: 5, jobLimit: null, excluded: true },
    ],
    ...overrides,
  };
}

const details = {
  1: {
    status: 'running',
    statusSummary: { completedAttempts: 80, runningAttempts: 4, failedAttempts: 2 },
    jobsStarted: 90,
    jobLimit: 100,
  },
  2: { status: 'completed', statusSummary: { completedAttempts: 40, runningAttempts: 0, failedAttempts: 1 } },
  3: { status: 'failed', statusSummary: { completedAttempts: 3, runningAttempts: 0, failedAttempts: 2 } },
};

describe('assessment progress counts', () => {
  it('treats waiting and running assessments as active', () => {
    expect(isProgressActive('waiting_for_scans')).toBe(true);
    expect(isProgressActive('running')).toBe(true);
    expect(isProgressActive('completed')).toBe(false);
    expect(isProgressActive('needs_decision')).toBe(false);
  });

  it('caps waiting jobs by what the job limit still allows', () => {
    const rows = scanProgressRows(assessment(), details, { 1: { queued: 25, phase: 'Workflow' } });
    expect(rows[0]).toMatchObject({ done: 80, running: 4, failed: 2, waiting: 10, waitingCapped: true });
    expect(rows[1]).toMatchObject({ done: 40, running: 0, waiting: 0 });
  });

  it('counts failed units of a member scan, not failed attempt rows a retry superseded', () => {
    const resumed = {
      ...details,
      1: { ...details[1], statusSummary: { ...details[1].statusSummary, failedAttempts: 4, failedUnits: 0 } },
    };
    expect(scanProgressRows(assessment(), resumed, {})[0].failed).toBe(0);
  });

  it('reports an unknown queue as null, not zero', () => {
    const rows = scanProgressRows(assessment(), details, {});
    expect(rows[0].waiting).toBeNull();
    const overall = overallProgress(assessment(), rows);
    expect(overall.jobs.waitingUnknown).toBe(1);
  });

  it('sums counted scans and the assessment stages, leaving out excluded scans', () => {
    const withJobs = assessment({
      counts: {
        jobs: [
          { stage: 'collect', jobs: 3, byStatus: { completed: 2, skipped: 1 } },
          { stage: 'validation', jobs: 6, byStatus: { completed: 1, running: 2, pending: 2, failed: 1 } },
        ],
      },
    });
    expect(assessmentJobTotals(withJobs)).toEqual({ done: 4, running: 2, waiting: 2, failed: 1, total: 9 });
    const rows = scanProgressRows(withJobs, details, { 1: { queued: 5 } });
    const overall = overallProgress(withJobs, rows);
    expect(overall.scans).toEqual({ total: 2, done: 1, failed: 0 });
    expect(overall.jobs).toMatchObject({ done: 124, running: 6, failed: 4, waiting: 7, waitingUnknown: 0 });
  });
});

describe('audit timeline', () => {
  it('counts finished jobs once and keeps unsettled events for the next read', () => {
    const now = T0 + 30 * MIN;
    let timeline = addAuditEvents(
      emptyTimeline(),
      'scan:1',
      [finished(1, T0), finished(2, T0 + 10_000), finished(3, T0 + MIN, 'failed'), finished(4, now - 10_000)],
      { now }
    );
    expect(timelineTotals(timeline)).toMatchObject({ done: 3, failed: 1 });
    // Events older than the settle time move the cursor; the newest stays to be read again.
    expect(auditCursor(timeline, 'scan:1')).toBe('3');
    timeline = addAuditEvents(timeline, 'scan:1', [finished(4, now - 10_000), finished(5, now - 5_000)], { now });
    expect(timelineTotals(timeline).done).toBe(4);
    // An id at or below the cursor is never counted again.
    timeline = addAuditEvents(timeline, 'scan:1', [finished(2, T0 + 10_000)], { now });
    expect(timelineTotals(timeline).done).toBe(4);
  });

  it('ignores interrupted jobs and other events', () => {
    const timeline = addAuditEvents(
      emptyTimeline(),
      'assessment:7',
      [finished(1, T0, 'interrupted'), { id: '2', createdAt: new Date(T0).toISOString(), event: 'attempt_finished' }],
      { now: T0 + 10 * MIN }
    );
    expect(timelineTotals(timeline).done).toBe(0);
    expect(auditCursor(timeline, 'assessment:7')).toBe('2');
  });

  it('builds cumulative and per-minute series in nice bins', () => {
    expect(binMinutesFor(30 * MIN)).toBe(1);
    expect(binMinutesFor(5 * 60 * MIN)).toBe(5);
    const events = Array.from({ length: 20 }, (_, index) => finished(index + 1, T0 + index * 30_000));
    const timeline = addAuditEvents(emptyTimeline(), 'scan:1', events, { now: T0 + 20 * MIN });
    const { points, binMinutes } = timelineSeries(timeline, { now: T0 + 20 * MIN });
    expect(binMinutes).toBe(1);
    expect(points).toHaveLength(20);
    expect(points[0]).toMatchObject({ cumulative: 2, perMinute: 2 });
    expect(points[points.length - 1].cumulative).toBe(20);
  });

  it('measures recent speed over the window, shortened for young runs', () => {
    const events = Array.from({ length: 30 }, (_, index) => finished(index + 1, T0 + index * 20_000));
    const timeline = addAuditEvents(emptyTimeline(), 'scan:1', events, { now: T0 + 10 * MIN });
    const speed = recentSpeedFromTimeline(timeline, { now: T0 + 10 * MIN });
    expect(speed.minutes).toBe(10);
    expect(speed.perMinute).toBe(3);
    const young = recentSpeedFromTimeline(timeline, { now: T0 + 5 * MIN });
    expect(young.minutes).toBe(5);
    expect(recentSpeedFromTimeline(emptyTimeline(), { now: T0 })).toBeNull();
  });
});

describe('browser samples', () => {
  it('appends in time order and bounds the list', () => {
    let samples = [];
    for (let index = 0; index < 5; index += 1)
      samples = addSample(samples, { at: T0 + index * MIN, done: index * 3 }, { max: 3 });
    expect(samples.map((sample) => sample.done)).toEqual([6, 9, 12]);
    expect(addSample(samples, { at: T0, done: 99 })).toBe(samples);
  });

  it('derives speed from the samples in the window', () => {
    const samples = Array.from({ length: 21 }, (_, index) => ({ at: T0 + index * MIN, done: index * 2, failed: 0 }));
    const speed = recentSpeedFromSamples(samples, { now: T0 + 20 * MIN });
    expect(speed.perMinute).toBe(2);
    expect(speed.minutes).toBe(10);
    expect(recentSpeedFromSamples(samples.slice(0, 1), { now: T0 })).toBeNull();
  });
});

describe('known-queue estimate', () => {
  const speed = { perMinute: 4, minutes: 10 };

  it('estimates only the work known now and says so', () => {
    const estimate = knownQueueEstimate({ running: 8, waiting: 112 }, speed);
    expect(estimate).toMatchObject({ kind: 'estimate', remaining: 120, seconds: 1800 });
    const text = describeKnownQueue(estimate, speed);
    expect(text.headline).toBe('Known queue drains in ~30 min');
    expect(text.note).toContain('not a finish time');
  });

  it('flags partial queues, stalls and missing speed', () => {
    const partial = knownQueueEstimate({ running: 2, waiting: 0, waitingUnknown: 1 }, speed);
    expect(partial.partial).toBe(true);
    expect(describeKnownQueue(partial, speed).note).toContain('not included');
    expect(knownQueueEstimate({ running: 2, waiting: 3 }, { perMinute: 0, minutes: 10 }).kind).toBe('stalled');
    expect(knownQueueEstimate({ running: 2, waiting: 3 }, null).kind).toBe('unknown');
    expect(knownQueueEstimate({ running: 0, waiting: 0 }, speed).kind).toBe('none');
  });

  it('rounds to the precision an estimate has', () => {
    expect(roundedDuration(20)).toBe('1 min');
    expect(roundedDuration(1820)).toBe('30 min');
    expect(roundedDuration(2 * 3600 + 500)).toBe('2 h 15 min');
    expect(roundedDuration(9 * 3600 + 1000)).toBe('9 h');
  });
});

describe('run duration and storage', () => {
  it('uses completion for finished runs and now for active ones', () => {
    const done = runDuration(
      {
        status: 'completed',
        createdAt: new Date(T0).toISOString(),
        completedAt: new Date(T0 + 90 * MIN).toISOString(),
      },
      { now: T0 + 999 * MIN }
    );
    expect(done).toMatchObject({ seconds: 5400, finished: true });
    expect(runDuration({ status: 'running', createdAt: new Date(T0).toISOString() }, { now: T0 + MIN }).seconds).toBe(
      60
    );
    expect(runDuration({ status: 'running' })).toBeNull();
  });

  it('falls back to an empty state for missing or broken storage', () => {
    expect(parseStoredProgress('not json')).toEqual({ timeline: emptyTimeline(), samples: [] });
    const stored = parseStoredProgress(
      JSON.stringify({
        timeline: { buckets: { 1: { done: 1 } }, sources: {} },
        samples: [{ at: 1, done: 2 }, { x: 1 }],
      })
    );
    expect(stored.samples).toHaveLength(1);
    expect(stored.timeline.buckets[1].done).toBe(1);
  });
});
