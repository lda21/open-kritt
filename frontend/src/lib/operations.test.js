import { describe, expect, it } from 'vitest';

import {
  backoffRemainingNow,
  bottleneckTally,
  bottleneckTone,
  describeEstimate,
  diskActivityModel,
  formatDuration,
  formatMbPerSecond,
  formatOpsPerSecond,
  levelFor,
  operationsModel,
  sparklinePath,
  sparklinePoints,
  viewState,
} from './operations.js';
import { operationsFixture } from './operationsFixtures.js';

describe('operations helpers', () => {
  it('formats durations compactly', () => {
    expect(formatDuration(null)).toBe('—');
    expect(formatDuration(42)).toBe('42 s');
    expect(formatDuration(1500)).toBe('25 min');
    expect(formatDuration(3900)).toBe('1 h 05 min');
    expect(formatDuration(3 * 86400 + 7200)).toBe('3 d 2 h');
  });

  it('never shows a number for unknown remaining work', () => {
    const unknown = describeEstimate({
      remaining_known: false,
      eta_seconds: null,
      known_work_eta_seconds: 900,
      unknown_reason: 'later stages are planned when this stage finishes',
    });
    expect(unknown.known).toBe(false);
    expect(unknown.text).toBe('Unknown');
    expect(unknown.note).toContain('at least 15 min');
    expect(describeEstimate(null).text).toBe('Unknown');
    const known = describeEstimate({
      remaining_known: true,
      eta_seconds: 1500,
      eta_low_seconds: 1250,
      eta_high_seconds: 1875,
      scope: 'workflow phase',
    });
    expect(known.text).toBe('~25 min');
    expect(known.range).toBe('21 min – 31 min');
    expect(describeEstimate({ remaining_known: true, eta_seconds: 0 }).text).toBe('Done');
  });

  it('grades levels and view states', () => {
    expect(levelFor(null, 1, 2)).toBe('unknown');
    expect(levelFor(80, 75, 90)).toBe('warn');
    expect(levelFor(95, 75, 90)).toBe('crit');
    expect(viewState(null)).toBe('loading');
    expect(viewState(null, { error: new Error('x') })).toBe('error');
    expect(viewState(operationsFixture('offline'))).toBe('not_reported');
    expect(viewState(operationsFixture('stale'))).toBe('stale');
    expect(viewState(operationsFixture('busy'))).toBe('live');
  });

  it('counts the backoff down from the engine report', () => {
    expect(backoffRemainingNow(184, 4, 10)).toBe(170);
    expect(backoffRemainingNow(5, 30, 0)).toBe(0);
    expect(backoffRemainingNow(null, 0, 0)).toBe(null);
  });

  it('builds rows with runner shares so starvation is visible', () => {
    const model = operationsModel(operationsFixture('busy'));
    expect(model.scans.map((row) => row.id)).toEqual(['41', '42', '44']);
    const [a, b, c] = model.scans;
    expect(a.share).toBeCloseTo(6 / 12);
    expect(b.share).toBeCloseTo(2 / 12);
    expect(c.queued).toBe(null);
    expect(c.incomplete).toBe(null);
    expect(a.incomplete).toBe(60);
    expect(model.assessments[0]).toMatchObject({ id: '7', name: 'Q4 platform review', queued: 38, running: 3 });
    expect(model.queued.unknownQueued).toBe(true);
    expect(model.overall.known).toBe(false);
  });

  it('draws sparkline paths with gaps', () => {
    const points = sparklinePoints([1, null, 3, 4], { width: 100, height: 20 });
    expect(points[1]).toBe(null);
    expect(sparklinePath(points)).toMatch(/^M\S+ \S+M\S+ \S+L/);
    expect(sparklinePoints([5], { width: 10, height: 10 })).toEqual([]);
  });
});

describe('disk activity and bottleneck history', () => {
  it('formats disk rates', () => {
    expect(formatOpsPerSecond(2760)).toBe('2760 ops/s');
    expect(formatOpsPerSecond(0.25)).toBe('0.3 ops/s');
    expect(formatMbPerSecond(96.24)).toBe('96.2 MB/s');
    expect(formatMbPerSecond(310.4)).toBe('310 MB/s');
    expect(formatMbPerSecond(null)).toBe('—');
  });

  it('adds reads and writes and compares them with the provisioned figures when set', () => {
    const activity = {
      available: true,
      device: 'nvme1n1',
      read_ops_per_second: 120,
      write_ops_per_second: 2760,
      read_mb_per_second: 4.5,
      write_mb_per_second: 96,
    };
    const plain = diskActivityModel(activity, {});
    expect(plain).toMatchObject({ available: true, measured: true, ops: 2880, mb: 100.5, usedFraction: null });
    const iopsOnly = diskActivityModel(activity, { disk_provisioned_iops: 3000, disk_provisioned_throughput_mb: null });
    expect(iopsOnly.usedFraction).toBeCloseTo(0.96);
    const both = diskActivityModel(activity, { disk_provisioned_iops: 6000, disk_provisioned_throughput_mb: 125 });
    expect(both.usedFraction).toBeCloseTo(100.5 / 125); // the busier of the two
    expect(diskActivityModel(activity, { disk_provisioned_iops: 0 }).provisionedIops).toBe(null);
  });

  it('keeps the reason when disk activity is not available or not measured yet', () => {
    const missing = diskActivityModel({ available: false, reason: 'disk statistics are not readable here' });
    expect(missing).toMatchObject({
      available: false,
      measured: false,
      reason: 'disk statistics are not readable here',
    });
    expect(diskActivityModel(undefined)).toMatchObject({ available: false, measured: false, ops: null });
    const first = diskActivityModel({
      available: true,
      device: 'sda',
      reason: 'first reading',
      write_ops_per_second: null,
    });
    expect(first).toMatchObject({ available: true, measured: false, device: 'sda' });
  });

  it('counts reports per bottleneck, most frequent first, skipping points without one', () => {
    const tally = bottleneckTally([
      { bottleneck: 'disk_io' },
      { bottleneck: 'ramping_up' },
      { bottleneck: 'disk_io' },
      {},
      { bottleneck: null },
      { bottleneck: 'configured_maximum' },
    ]);
    expect(tally).toEqual([
      { code: 'disk_io', count: 2 },
      { code: 'configured_maximum', count: 1 },
      { code: 'ramping_up', count: 1 },
    ]);
    expect(bottleneckTally(undefined)).toEqual([]);
    const model = operationsModel(operationsFixture('diskBound'));
    expect(model.bottleneckTally).toEqual([
      { code: 'disk_io', count: 60 },
      { code: 'ramping_up', count: 30 },
    ]);
    expect(model.host).toMatchObject({ ioPressure: 4, ioPressureAvg60: 23.5, ioPressureAvg300: 27.9 });
  });
});

describe('bottleneckTone', () => {
  it('marks out-of-usage waits like provider throttling', () => {
    expect(bottleneckTone('no_eligible_account')).toBe('pend');
    expect(bottleneckTone('provider_throttling')).toBe('pend');
    expect(bottleneckTone('runner_slots')).toBe('run');
  });
});
