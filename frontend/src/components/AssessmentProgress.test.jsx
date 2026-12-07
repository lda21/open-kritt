import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';

import { AssessmentProgressView } from './AssessmentProgress.jsx';
import { addAuditEvents, emptyTimeline } from '../lib/assessmentProgress.js';

const MIN = 60_000;
const T0 = Date.parse('2026-01-01T10:00:00Z');
const html = (node) => renderToStaticMarkup(<MemoryRouter>{node}</MemoryRouter>);

function assessment(overrides = {}) {
  return {
    id: '7',
    status: 'waiting_for_scans',
    createdAt: new Date(T0).toISOString(),
    counts: { jobs: [] },
    members: [
      { id: '1', status: 'running', workflowName: 'wf-a', jobsStarted: 30, jobLimit: 400, excluded: false },
      { id: '2', status: 'completed', workflowName: 'wf-b', jobsStarted: 12, jobLimit: null, excluded: false },
    ],
    ...overrides,
  };
}

const scanDetails = {
  1: { status: 'running', statusSummary: { completedAttempts: 26, runningAttempts: 4, failedAttempts: 1 } },
  2: { status: 'completed', statusSummary: { completedAttempts: 12, runningAttempts: 0, failedAttempts: 0 } },
};

const operations = {
  available: true,
  stale: false,
  status: {
    scan_work: { 1: { phase: 'workflow', pending_jobs: 36 } },
    progress: { scan_jobs: { 1: { running_step: 4 } } },
  },
  names: { scans: {}, assessments: {} },
};

function auditTimeline(now) {
  const events = Array.from({ length: 38 }, (_, index) => ({
    id: String(index + 1),
    createdAt: new Date(T0 + index * 15_000).toISOString(),
    event: 'job_finished',
    payload: { status: 'completed' },
  }));
  return addAuditEvents(emptyTimeline(), 'scan:1', events, { now });
}

describe('AssessmentProgressView', () => {
  it('shows counts, per-scan bars and an honestly labelled estimate while running', () => {
    const now = T0 + 10 * MIN;
    const markup = html(
      <AssessmentProgressView
        assessment={assessment()}
        scanDetails={scanDetails}
        operations={operations}
        timeline={auditTimeline(now)}
        now={now}
        updatedAt={now - 5000}
      />
    );
    expect(markup).toContain('RUN PROGRESS');
    expect(markup).toContain('Refreshes every 20 s');
    expect(markup).toContain('updated 5 s ago');
    expect(markup).toContain('Known work done in');
    expect(markup).toContain('not a finish time');
    expect(markup).toContain('36 waiting');
    expect(markup).toContain('30 of 400 job limit started');
    expect(markup).toContain('job audit log');
    expect(markup).toContain('How this is measured');
    expect(markup).toContain('PROGRESS');
    expect(markup).toContain('REMAINING BY SCAN');
  });

  it('labels a browser-sampled chart and an unreported queue', () => {
    const now = T0 + 10 * MIN;
    const samples = [
      { at: T0, done: 10, failed: 0 },
      { at: T0 + 5 * MIN, done: 20, failed: 0 },
    ];
    const markup = html(
      <AssessmentProgressView
        assessment={assessment()}
        scanDetails={scanDetails}
        operations={{ available: false }}
        timeline={emptyTimeline()}
        samples={samples}
        now={now}
      />
    );
    expect(markup).toContain('sampled by this browser');
    expect(markup).toContain('waiting not reported');
    expect(markup).toContain('queue not reported for 1 scan');
  });

  it('shows the total duration and offers the timeline once finished', () => {
    const markup = html(
      <AssessmentProgressView
        assessment={assessment({
          status: 'completed',
          completedAt: new Date(T0 + 125 * MIN).toISOString(),
          members: assessment().members.map((member) => ({ ...member, status: 'completed' })),
        })}
        scanDetails={{ ...scanDetails, 1: { ...scanDetails[1], status: 'completed' } }}
        timeline={emptyTimeline()}
        now={T0 + 999 * MIN}
        historyShown={false}
      />
    );
    expect(markup).toContain('Total duration');
    expect(markup).toContain('2 h 05 min');
    expect(markup).toContain('Show run timeline');
    expect(markup).not.toContain('Known work done in');
    expect(markup).not.toContain('Scans keep adding jobs');
  });

  it('draws a burn-up with the known total, direct labels, a projection and the summary figures', () => {
    const now = T0 + 30 * MIN;
    const starts = Array.from({ length: 60 }, (_, index) => ({
      id: String(1000 + index),
      createdAt: new Date(T0 + index * 20_000).toISOString(),
      event: 'attempt_started',
      attempt: 1,
      payload: {},
    }));
    const late = Array.from({ length: 20 }, (_, index) => ({
      id: String(2000 + index),
      createdAt: new Date(T0 + 20 * MIN + index * 30_000).toISOString(),
      event: 'job_finished',
      payload: { status: 'completed' },
    }));
    const timeline = addAuditEvents(
      addAuditEvents(auditTimeline(now), 'scan:1:starts', starts, { now }),
      'scan:1',
      late,
      { now }
    );
    const samples = Array.from({ length: 11 }, (_, index) => ({
      at: T0 + (20 + index) * MIN,
      done: 38,
      failed: 1,
      remaining: 40 - index,
    }));
    const markup = html(
      <AssessmentProgressView
        assessment={assessment()}
        scanDetails={scanDetails}
        operations={{
          ...operations,
          status: {
            ...operations.status,
            engine_running_units: { scans: { 1: 4 } },
            pools: { runners: { running: 6 } },
          },
        }}
        timeline={timeline}
        samples={samples}
        now={now}
      />
    );
    // Direct labels instead of a legend; the duplicate "jobs started" line is gone.
    expect(markup).toContain('Known total 88');
    expect(markup).toContain('Completed 58');
    expect(markup).toContain('30 left</text>');
    expect(markup).not.toContain('lower bound');
    expect(markup).not.toContain('before known-job tracking');
    expect(markup).toContain('total tracked from here');
    expect(markup).toMatch(/Done in ~[^<]+ at this speed/);
    expect(markup).toContain('Scans keep adding jobs, so the total can still grow.');
    expect(markup).toContain('Runners');
    expect(markup).toContain('Peak');
    expect(markup).toContain('Avg');
    expect(markup).toContain('Data table');
  });
});
