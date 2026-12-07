import { describe, expect, it } from 'vitest';

import { addAuditEvents, addSample, emptyTimeline, timelineTotals } from './assessmentProgress.js';
import {
  averageSpeed,
  burndownSeries,
  chartTimeEnd,
  clipProjection,
  countsAt,
  cumulativeBuckets,
  elapsedTicks,
  formatCount,
  formatElapsed,
  knownWork,
  niceTicks,
  peakSpeedFromSamples,
  peakSpeedFromTimeline,
  projectBurnup,
  remainingRows,
  runnersInUse,
  sampleAt,
  scopeSegments,
  spreadLabels,
  standing,
} from './burndown.js';

const MIN = 60_000;
const T0 = Date.parse('2026-01-01T10:00:00Z');
let nextId = 1;

const finished = (at, status = 'completed') => ({
  id: String(nextId++),
  createdAt: new Date(at).toISOString(),
  event: 'job_finished',
  payload: { status },
});
const started = (at, attempt = 1) => ({
  id: String(nextId++),
  createdAt: new Date(at).toISOString(),
  event: 'attempt_started',
  attempt,
  payload: {},
});

describe('audit timeline with job starts', () => {
  it('counts first attempts as starts and interrupted finishes separately', () => {
    const timeline = addAuditEvents(
      emptyTimeline(),
      'scan:1:starts',
      [started(T0), started(T0 + 10_000), started(T0 + 20_000, 2), started(T0 + MIN)],
      { now: T0 + 60 * MIN }
    );
    const withFinishes = addAuditEvents(
      timeline,
      'scan:1',
      [finished(T0 + 30_000), finished(T0 + 2 * MIN, 'interrupted'), finished(T0 + 2 * MIN, 'failed')],
      { now: T0 + 60 * MIN }
    );
    const prefix = cumulativeBuckets(withFinishes);
    expect(prefix.at(-1)).toMatchObject({ started: 3, done: 1, failed: 1, interrupted: 1 });
    expect(countsAt(prefix, T0)).toMatchObject({ started: 0, done: 0 });
    // The bucket of minute 0 counts once anything after its start is asked for.
    expect(countsAt(prefix, T0 + 1)).toMatchObject({ started: 2, done: 1 });
    expect(timelineTotals(withFinishes)).toMatchObject({ done: 1, failed: 1 });
  });
});

describe('browser samples with the queue', () => {
  it('keeps the remaining queue and thins to about one sample a minute', () => {
    let samples = [];
    for (let index = 0; index < 7; index += 1) {
      samples = addSample(samples, {
        at: T0 + index * 20_000,
        done: index,
        remaining: 50 - index,
        partial: index === 6,
      });
    }
    // 0 s, 60 s, then the newest (120 s) replacing 80 s / 100 s.
    expect(samples.map((sample) => sample.at - T0)).toEqual([0, 60_000, 120_000]);
    expect(samples.at(-1)).toEqual({ at: T0 + 120_000, done: 6, failed: 0, remaining: 44, partial: true });
  });

  it('finds the sample in force at a time, within the gap limit', () => {
    const samples = [{ at: T0 }, { at: T0 + 2 * MIN }];
    expect(sampleAt(samples, T0 + MIN)).toBe(samples[0]);
    expect(sampleAt(samples, T0 + 2 * MIN)).toBe(samples[1]);
    expect(sampleAt(samples, T0 - 1)).toBeNull();
    expect(sampleAt(samples, T0 + 30 * MIN, 5 * MIN)).toBeNull();
  });
});

describe('burndownSeries', () => {
  // 20 jobs start in the first 10 minutes, one finishes every minute from minute 2.
  function auditRun() {
    const starts = Array.from({ length: 20 }, (_, index) => started(T0 + index * 30_000));
    const finishes = Array.from({ length: 18 }, (_, index) => finished(T0 + (index + 2) * MIN + 5_000));
    let timeline = addAuditEvents(emptyTimeline(), 'scan:1:starts', starts, { now: T0 + 60 * MIN });
    timeline = addAuditEvents(timeline, 'scan:1', finishes, { now: T0 + 60 * MIN });
    return timeline;
  }

  it('reconstructs completed and jobs started for the whole run and scope only where sampled', () => {
    const timeline = auditRun();
    // The browser recorded the queue from minute 10 on: 40 jobs known then (10 finished + 30 queued).
    const samples = [
      { at: T0 + 10 * MIN, done: 8, failed: 0, remaining: 30 },
      { at: T0 + 15 * MIN, done: 13, failed: 0, remaining: 27 },
      { at: T0 + 20 * MIN, done: 18, failed: 0, remaining: 22 },
    ];
    const series = burndownSeries({ timeline, samples, start: T0, now: T0 + 20 * MIN });
    expect(series.source).toBe('audit');
    expect(series.binMinutes).toBe(1);
    expect(series.points).toHaveLength(21);
    expect(series.observedFrom).toBe(T0 + 10 * MIN);
    expect(series.hasStarts).toBe(true);
    const at = (minute) => series.points.find((point) => point.at === T0 + minute * MIN);
    expect(at(0)).toMatchObject({ completed: 0, started: 0, scope: null, remaining: null });
    expect(at(5)).toMatchObject({ completed: 3, started: 10, scope: null });
    // Scope = jobs finished when the sample was taken + the queue in that sample.
    expect(at(10)).toMatchObject({ completed: 8, scope: 8 + 30, remaining: 30 });
    expect(at(12)).toMatchObject({ scope: 38, remaining: 30 });
    expect(at(20)).toMatchObject({ completed: 18, started: 20, scope: 18 + 22, remaining: 22 });
  });

  it('leaves long gaps between samples empty instead of drawing through them', () => {
    const samples = [
      { at: T0, done: 0, failed: 0, remaining: 10 },
      { at: T0 + 20 * MIN, done: 10, failed: 1, remaining: 4 },
    ];
    const series = burndownSeries({ timeline: emptyTimeline(), samples, start: T0, now: T0 + 20 * MIN });
    expect(series.source).toBe('browser');
    expect(series.points[0]).toMatchObject({ completed: 0, scope: 10, remaining: 10 });
    expect(series.points[10]).toMatchObject({ completed: null, scope: null, remaining: null });
    expect(series.points.at(-1)).toMatchObject({ completed: 10, failed: 1, scope: 15, remaining: 4 });
  });

  it('marks samples whose queue was only partly reported', () => {
    const series = burndownSeries({
      timeline: emptyTimeline(),
      samples: [{ at: T0, done: 0, failed: 0, remaining: 5, partial: true }],
      start: T0,
      now: T0 + MIN,
    });
    expect(series.partial).toBe(true);
    expect(series.points[0].partial).toBe(true);
  });

  it('returns no points without a start or data', () => {
    expect(burndownSeries({ timeline: emptyTimeline(), samples: [] }).points).toEqual([]);
  });

  it('uses coarser steps for long runs', () => {
    const series = burndownSeries({ timeline: auditRun(), start: T0, now: T0 + 10 * 60 * MIN });
    expect(series.binMinutes).toBe(5);
    expect(series.points.length).toBeLessThanOrEqual(121);
    expect(series.points.at(-1).at).toBe(T0 + 10 * 60 * MIN);
  });
});

describe('known-total line across sampling gaps', () => {
  const point = (minute, scope) => ({ at: T0 + minute * MIN, scope });

  it('keeps observed runs and bridges the gaps between them', () => {
    const points = [
      point(0, null),
      point(1, null),
      point(2, 100),
      point(3, 102),
      point(4, null),
      point(5, null),
      point(6, 110),
      point(7, null),
      point(8, 115),
      point(9, 116),
    ];
    const segments = scopeSegments(points);
    expect(segments.map((segment) => segment.kind)).toEqual(['observed', 'bridge', 'observed', 'bridge', 'observed']);
    expect(segments[0].points.map((p) => p.value)).toEqual([100, 102]);
    // A bridge runs from the last observed value before the gap to the first one after it.
    expect(segments[1].points).toEqual([
      { at: T0 + 3 * MIN, value: 102 },
      { at: T0 + 6 * MIN, value: 110 },
    ]);
    // A single observed point is still its own run.
    expect(segments[2].points).toEqual([{ at: T0 + 6 * MIN, value: 110 }]);
    expect(segments[4].points.at(-1)).toEqual({ at: T0 + 9 * MIN, value: 116 });
  });

  it('draws nothing before the first or without any observation', () => {
    expect(scopeSegments([point(0, null), point(1, null)])).toEqual([]);
    expect(scopeSegments([point(0, null), point(1, 5)])).toEqual([
      { kind: 'observed', points: [{ at: T0 + MIN, value: 5 }] },
    ]);
    expect(scopeSegments(null)).toEqual([]);
  });

  it('bridges the gaps of a series with three short sampling windows', () => {
    const timeline = addAuditEvents(
      emptyTimeline(),
      'scan:1',
      Array.from({ length: 150 }, (_, index) => finished(T0 + index * MIN + 1000)),
      { now: T0 + 999 * MIN }
    );
    const window = (fromMinute) =>
      Array.from({ length: 10 }, (_, index) => ({
        at: T0 + (fromMinute + index) * MIN,
        done: fromMinute + index,
        failed: 0,
        remaining: 300 - (fromMinute + index),
      }));
    const samples = [...window(90), ...window(112), ...window(140)];
    const series = burndownSeries({ timeline, samples, start: T0, now: T0 + 150 * MIN });
    const segments = scopeSegments(series.points);
    expect(segments.map((segment) => segment.kind)).toEqual(['observed', 'bridge', 'observed', 'bridge', 'observed']);
    expect(segments[0].points[0].at).toBe(series.observedFrom);
    // Completed comes from the audit log and is continuous.
    expect(series.points.every((p) => p.completed !== null)).toBe(true);
  });
});

describe('burn-up projection', () => {
  const points = [{ at: T0, completed: 50, failed: 2, scope: 92 }];

  it('reads where the work stands', () => {
    expect(standing(points[0])).toEqual({ at: T0, completed: 50, failed: 2, finished: 52, total: 92, remaining: 40 });
    expect(standing({ at: T0, completed: 5, scope: null })).toBeNull();
    // A sample taken a moment before more jobs finished never shows a negative gap.
    expect(standing({ at: T0, completed: 10, failed: 0, scope: 8 })).toMatchObject({ total: 10, remaining: 0 });
  });

  it('rises from the finished jobs to the known total at the current speed', () => {
    const projection = projectBurnup(points, 4);
    expect(projection.minutes).toBe(10);
    expect(projection.remaining).toBe(40);
    expect(projection.from).toEqual({ at: T0, value: 52 });
    expect(projection.to).toEqual({ at: T0 + 10 * MIN, value: 92 });
    expect(projectBurnup(points, 0)).toBeNull();
    expect(projectBurnup([{ at: T0, completed: 92, failed: 0, scope: 92 }], 4)).toBeNull();
    expect(projectBurnup([{ at: T0, completed: 5, scope: null }], 4)).toBeNull();
  });

  it('is clipped at the chart edge with the value interpolated', () => {
    const projection = projectBurnup(points, 4);
    const clipped = clipProjection(projection, T0 + 5 * MIN);
    expect(clipped.clipped).toBe(true);
    expect(clipped.to).toEqual({ at: T0 + 5 * MIN, value: 72 });
    expect(clipProjection(projection, T0 + 60 * MIN).clipped).toBe(false);
  });

  it('extends the time axis by at most twice the elapsed time', () => {
    const far = { to: { at: T0 + 100 * 60 * MIN } };
    expect(chartTimeEnd(T0, T0 + 60 * MIN, far)).toBe(T0 + 180 * MIN);
    expect(chartTimeEnd(T0, T0 + 5 * MIN, far)).toBe(T0 + 20 * MIN);
    // 2 h 35 elapsed and 3 h 15 to go: the end of the projection is visible.
    const realistic = { to: { at: T0 + (155 + 195) * MIN } };
    expect(chartTimeEnd(T0, T0 + 155 * MIN, realistic)).toBe(T0 + 350 * MIN);
    expect(chartTimeEnd(T0, T0 + 60 * MIN, null)).toBe(T0 + 60 * MIN);
  });
});

describe('direct labels', () => {
  it('keeps labels apart, in order and inside the plot', () => {
    expect(spreadLabels([10, 100, 200], { gap: 18 })).toEqual([10, 100, 200]);
    expect(spreadLabels([50, 55, 60], { gap: 18, top: 0, bottom: 300 })).toEqual([50, 68, 86]);
    expect(spreadLabels([290, 295], { gap: 18, top: 0, bottom: 300 })).toEqual([282, 300]);
    // Input order is kept in the output even when the wanted positions are not sorted.
    expect(spreadLabels([60, 50], { gap: 18 })).toEqual([68, 50]);
  });

  it('groups thousands', () => {
    expect(formatCount(1157)).toBe('1,157');
    expect(formatCount(null)).toBe('—');
  });
});

describe('axes', () => {
  it('picks round value ticks', () => {
    expect(niceTicks(0).ticks).toEqual([0, 1]);
    expect(niceTicks(38)).toMatchObject({ max: 40, ticks: [0, 10, 20, 30, 40] });
    expect(niceTicks(1234).max).toBe(1250);
  });

  it('picks readable elapsed ticks and labels', () => {
    expect(elapsedTicks(20 * MIN).map((tick) => tick / MIN)).toEqual([0, 5, 10, 15, 20]);
    expect(elapsedTicks(5 * 60 * MIN).map((tick) => tick / MIN)).toEqual([0, 60, 120, 180, 240, 300]);
    expect(formatElapsed(0)).toBe('0');
    expect(formatElapsed(45 * MIN)).toBe('45 min');
    expect(formatElapsed(150 * MIN)).toBe('2 h 30');
    expect(formatElapsed(72 * 60 * MIN)).toBe('3 d');
  });
});

describe('summary figures', () => {
  it('sums the known work and its finished share', () => {
    const work = knownWork({ done: 30, failed: 2, running: 4, waiting: 44, waitingUnknown: 1 });
    expect(work).toMatchObject({ total: 80, remaining: 48, finished: 32, percent: 40, partial: true });
    expect(knownWork({}).percent).toBeNull();
  });

  it('averages over the run and finds the peak window', () => {
    expect(averageSpeed(120, 3600).perMinute).toBe(2);
    expect(averageSpeed(5, 30)).toBeNull();
    // 1 job a minute for 20 minutes, then 5 a minute for 10 minutes.
    const events = [
      ...Array.from({ length: 20 }, (_, index) => finished(T0 + index * MIN)),
      ...Array.from({ length: 50 }, (_, index) => finished(T0 + 20 * MIN + index * 12_000)),
    ];
    const timeline = addAuditEvents(emptyTimeline(), 'scan:1', events, { now: T0 + 999 * MIN });
    const peak = peakSpeedFromTimeline(timeline);
    expect(peak.perMinute).toBe(5);
    expect(peak.at).toBe(T0 + 30 * MIN);
    const short = addAuditEvents(emptyTimeline(), 'scan:1', events.slice(0, 3), { now: T0 + 999 * MIN });
    expect(peakSpeedFromTimeline(short)).toBeNull();
  });

  it('finds the peak from browser samples', () => {
    const samples = Array.from({ length: 31 }, (_, index) => ({
      at: T0 + index * MIN,
      done: index <= 20 ? index : 20 + (index - 20) * 3,
    }));
    expect(peakSpeedFromSamples(samples).perMinute).toBe(3);
    expect(peakSpeedFromSamples(samples.slice(0, 5))).toBeNull();
  });

  it('counts the runners of the member scans and the assessment', () => {
    const assessment = {
      id: '7',
      members: [
        { id: '1', excluded: false },
        { id: '3', excluded: true },
      ],
    };
    const operations = {
      available: true,
      status: {
        pools: { runners: { running: 12, target: 16 } },
        engine_running_units: { scans: { 1: 5, 2: 4, 3: 1 }, assessments: { 7: 2 } },
      },
      names: { scans: {}, assessments: {} },
    };
    expect(runnersInUse(operations, assessment)).toMatchObject({ mine: 7, engine: 12, target: 16 });
    expect(runnersInUse({ available: false }, assessment)).toBeNull();
  });

  it('lists remaining work per scan and for the assessment stages', () => {
    const rows = remainingRows(
      [
        { id: '1', workflowName: 'wf', status: 'running', done: 3, failed: 0, running: 2, waiting: 5 },
        { id: '2', workflowName: 'wf', status: 'running', done: 3, failed: 0, running: 2, waiting: null },
        { id: '3', excluded: true, running: 0, waiting: 0 },
      ],
      { total: 4, done: 1, failed: 0, running: 1, waiting: 2 }
    );
    expect(rows.map((row) => row.remaining)).toEqual([7, null, 3]);
    expect(rows.at(-1).label).toBe('assessment stages');
  });
});
