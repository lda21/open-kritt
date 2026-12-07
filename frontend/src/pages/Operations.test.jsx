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
