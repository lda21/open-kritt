import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { ContinueScanButton, RefreshAssessmentButton, RetryFailedUnitsButton } from './JobLimitControls.jsx';

const outcome = { reached: true, limit: 400, used: 400, notStarted: 74, notStartedBySteps: [], continuable: true };

describe('job-limit controls', () => {
  it('shows "Continue scan" with the un-started count only for continuable scans', () => {
    expect(renderToStaticMarkup(<ContinueScanButton scan={{ id: '52', jobLimitOutcome: outcome }} />)).toContain(
      'Continue scan (74 not started)'
    );
    expect(
      renderToStaticMarkup(
        <ContinueScanButton scan={{ id: '52', jobLimitOutcome: { ...outcome, continuable: false } }} />
      )
    ).toBe('');
    expect(renderToStaticMarkup(<ContinueScanButton scan={{ id: '1', jobLimitOutcome: null }} />)).toBe('');
  });

  it('shows "Retry failed units" only for completed or stopped scans with failed (not refused) units', () => {
    const units = [
      { unit_id: 'a', status: 'failed' },
      { unit_id: 'b', status: 'refused' },
    ];
    expect(
      renderToStaticMarkup(<RetryFailedUnitsButton scan={{ id: '7', status: 'completed', incomplete_units: units }} />)
    ).toContain('Retry failed units (1)');
    expect(
      renderToStaticMarkup(<RetryFailedUnitsButton scan={{ id: '7', status: 'running', incomplete_units: units }} />)
    ).toBe('');
    expect(
      renderToStaticMarkup(
        <RetryFailedUnitsButton scan={{ id: '7', status: 'completed', incomplete_units: [units[1]] }} />
      )
    ).toBe('');
  });

  it('shows "Refresh assessment" with the new-finding count, disabled with the reason when unavailable', () => {
    const base = { id: '8', status: 'completed', configuration: { jobLimit: 3000 } };
    expect(
      renderToStaticMarkup(
        <RefreshAssessmentButton
          assessment={{ ...base, refresh: { available: true, newFindings: 37, modelJobs: 2400 } }}
        />
      )
    ).toContain('Refresh assessment (37 new)');
    const disabled = renderToStaticMarkup(
      <RefreshAssessmentButton
        assessment={{
          ...base,
          refresh: { available: false, reason: 'The member scans have no findings the assessment lacks.' },
        }}
      />
    );
    expect(disabled).toContain('disabled');
    expect(disabled).toContain('no findings the assessment lacks');
    expect(renderToStaticMarkup(<RefreshAssessmentButton assessment={{ ...base, status: 'running' }} />)).toBe('');
  });
});
