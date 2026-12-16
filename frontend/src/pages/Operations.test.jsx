import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';

import { OperationsView } from './Operations.jsx';
import { OperationsSummaryView } from '../components/operations/OperationsSummary.jsx';
import { operationsFixture } from '../lib/operationsFixtures.js';

const NOW = Date.parse('2026-12-07T10:00:10Z');

function render(response, props = {}) {
  return renderToStaticMarkup(
    <MemoryRouter>
      <OperationsView response={response} fetchedAt={NOW - 2000} now={NOW} onRetry={() => {}} {...props} />
    </MemoryRouter>
  );
}

describe('operations page', () => {
  it('shows that the engine is offline when it has not reported', () => {
    const html = render(operationsFixture('offline'));
    expect(html).toContain('The engine is not reporting');
    expect(html).not.toContain('Active runners');
  });

  it('shows an API error without data', () => {
    const html = render(null, { error: new Error('Request failed (502)'), fetchedAt: null });
    expect(html).toContain('Request failed (502)');
  });

  it('keeps the last figures and says so when a refresh fails', () => {
    const html = render(operationsFixture('busy'), { error: new Error('Network down') });
    expect(html).toContain('Refresh failed');
    expect(html).toContain('Active runners');
  });

  it('renders an idle engine with empty tables', () => {
    const html = render(operationsFixture('idle'));
    expect(html).toContain('No queued work');
    expect(html).toContain('No scan is running.');
    expect(html).toContain('No assessment is running.');
    expect(html).toContain('Updated 2 s ago');
  });

  it('renders a busy engine with tiles, tables, gauges and sparklines', () => {
    const html = render(operationsFixture('busy'));
    expect(html).toContain('Configured maximum reached');
    expect(html).toContain('memory budget = 12');
    expect(html).toContain('href="/scans/41"');
    expect(html).toContain('acme/payments-api');
    expect(html).toContain('href="/assessments/7"');
    expect(html).toContain('~25 min');
    expect(html).toContain('estimate for the workflow phase');
    expect(html).toContain('Unknown');
    expect(html).toContain('unknown');
    expect(html).toContain('role="meter"');
    expect(html).toContain('aria-labelledby="ops-host"');
    expect(html).toContain('<caption>Running scans</caption>');
    expect(html).toMatch(/aria-label="Concurrency, last 90 samples/);
    expect(html).not.toContain('Stale figures');
  });

  it('shows provider throttling with a countdown and the per-account gate', () => {
    const html = render(operationsFixture('throttled'));
    // 184 s at report time, report 4 s old, fetched 2 s ago.
    expect(html).toContain('Provider throttling (backing off, 178 s left)');
    expect(html).toContain('rate limited');
    expect(html).toContain('Waiting for an account slot');
    expect(html).toContain('ENGINE_ADAPTIVE_THROTTLE_COOLDOWN_SECONDS = 300');
  });

  it('shows I/O stall over three windows, disk activity and what held concurrency back', () => {
    const html = render(operationsFixture('diskBound'));
    expect(html).toContain('Current bottleneck');
    expect(html).toContain('>disk_io</code>');
    expect(html).toContain('io stall 28.0% (lowering the runners target)');
    expect(html).toContain('What held concurrency back');
    expect(html).toContain('last 90 reports');
    expect(html).toMatch(/disk io<\/span><strong>60<\/strong>/);
    expect(html).toMatch(/ramping up<\/span><strong>30<\/strong>/);
    // 4% now hides nothing: the 1 min figure is above the 20% threshold.
    expect(html).toContain('4.0% now');
    expect(html).toContain('23.5% over 1 min · 27.9% over 5 min · lowers concurrency at 20% (10 s figure)');
    expect(html).toMatch(/aria-label="I\/O stall" [^>]*aria-valuetext="4.0% now, Critical"/);
    expect(html).toContain('2880 ops/s · 101 MB/s');
    expect(html).toContain('read 120 ops/s, 4.5 MB/s · write 2760 ops/s, 96.2 MB/s · disk nvme1n1');
    expect(html).toContain('bar: share of the provisioned 3000 IOPS / 125 MB/s');
    expect(html).toMatch(/aria-label="Disk activity" [^>]*aria-valuenow="96"/);
    expect(html).toMatch(/aria-label="I\/O stall, last 90 samples/);
    expect(html).toMatch(/aria-label="Disk writes, last 90 samples/);
  });

  it('shows plain disk figures without provisioned limits and says when they are not available', () => {
    const busy = render(operationsFixture('busy'));
    expect(busy).toContain('Disk activity');
    expect(busy).not.toContain('aria-label="Disk activity"');
    expect(busy).toContain('read 43 ops/s, 1.3 MB/s · write 610 ops/s, 38.4 MB/s · disk nvme1n1');
    const response = operationsFixture('busy');
    response.status.host.disk_activity = {
      available: false,
      reason: 'disk statistics are not readable here',
    };
    const unavailable = render(response);
    expect(unavailable).toContain('Not available');
    expect(unavailable).toContain('disk statistics are not readable here');
    // An engine from before this change reports neither figure: the rows still render.
    delete response.status.host.disk_activity;
    delete response.status.host.io_pressure_avg60;
    const old = render(response);
    expect(old).toContain('— over 1 min');
    expect(old).toContain('Not available');
  });

  it('warns when the figures are stale', () => {
    const html = render(operationsFixture('stale'));
    expect(html).toContain('Stale figures');
    expect(html).toContain('role="status"');
  });
});

describe('operations summary chip', () => {
  const chip = (response, props) =>
    renderToStaticMarkup(
      <MemoryRouter>
        <OperationsSummaryView response={response} {...props} />
      </MemoryRouter>
    );

  it('summarises one scan, the whole engine, or an offline engine', () => {
    expect(chip(operationsFixture('busy'), { scanId: 41 })).toContain('6 runners (50% of busy)');
    expect(chip(operationsFixture('busy'), { scanId: 41 })).toContain('est. ~25 min');
    expect(chip(operationsFixture('busy'), { assessmentId: 7 })).toContain('est. unknown');
    expect(chip(operationsFixture('idle'), {})).toContain('0/12 runners busy');
    expect(chip(operationsFixture('offline'), {})).toContain('Engine not reporting');
    expect(chip(operationsFixture('stale'), { scanId: 41 })).toContain('Stale');
    expect(chip(null, {})).toBe('');
  });
});
