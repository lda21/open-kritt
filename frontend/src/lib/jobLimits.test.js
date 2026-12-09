import { describe, expect, it } from 'vitest';
import {
  assessmentRefreshOffer,
  continuationEstimateText,
  continuationLimitError,
  failedUnitRetryOffer,
  failedUnitRetryText,
  refreshLimitError,
  scanJobLimitNotice,
  suggestedContinuationLimit,
  suggestedRunToCompletionCap,
} from './jobLimits.js';

const outcome = (overrides = {}) => ({
  reached: true,
  limit: 400,
  used: 400,
  notStarted: 74,
  notStartedBySteps: [
    { stepId: '2', stepName: 'Trace reachable flows', depth: 1, count: 70 },
    { stepId: '3', stepName: 'Investigate flow vulnerabilities', depth: 2, count: 4 },
  ],
  continuable: true,
  continuations: [],
  ...overrides,
});

describe('scan job-limit notice', () => {
  it('lists the un-started units per step and offers to continue a completed scan', () => {
    const notice = scanJobLimitNotice({ status: 'completed', jobLimitOutcome: outcome() });
    expect(notice.continuable).toBe(true);
    expect(notice.notStarted).toBe(74);
    expect(notice.text).toContain('400-job limit after starting 400 jobs');
    expect(notice.text).toContain(
      '74 units were not started (70 Trace reachable flows, 4 Investigate flow vulnerabilities)'
    );
    expect(notice.text).toContain('Continue the scan');
  });

  it('is absent for scans no limit cut and points stopped, non-continuable scans at Run config', () => {
    expect(scanJobLimitNotice({ status: 'completed', jobLimitOutcome: null })).toBeNull();
    expect(scanJobLimitNotice({ status: 'completed', jobLimitOutcome: { reached: false, notStarted: 0 } })).toBeNull();
    const stopped = scanJobLimitNotice({
      status: 'stopped',
      jobLimitOutcome: outcome({ notStarted: 1, notStartedBySteps: [], continuable: false }),
    });
    expect(stopped.text).toContain('1 unit was not started;');
    expect(stopped.text).toContain('Run config');
  });
});

describe('continuation limit', () => {
  it('suggests the used jobs plus the estimate, rounded up to 50', () => {
    expect(suggestedContinuationLimit(outcome(), { estimatedJobs: 362 })).toBe(800);
    expect(suggestedContinuationLimit(outcome(), null)).toBe(500);
  });

  it('rejects limits that do not exceed the jobs already started', () => {
    expect(continuationLimitError('400', outcome())).toMatch(/above 400/);
    expect(continuationLimitError('abc', outcome())).toMatch(/whole number/);
    expect(continuationLimitError('500', outcome())).toBeNull();
  });

  it('words the estimate and flags unknown fan-out', () => {
    expect(continuationEstimateText(null)).toBeNull();
    expect(continuationEstimateText({ estimatedJobs: 362, lowerBound: 74, unknown: false })).toContain(
      'About 362 more analysis jobs (at least 74)'
    );
    expect(continuationEstimateText({ estimatedJobs: 74, lowerBound: 74, unknown: true })).toContain(
      'Remaining work is unknown: at least 74'
    );
  });

  it('says plainly whether the remaining work is known, extrapolated or unknown', () => {
    expect(continuationEstimateText({ estimatedJobs: 4, lowerBound: 4, remainingWork: 'known' })).toBe(
      '4 more analysis jobs: the units left unstarted lead to no further units.'
    );
    const estimated = continuationEstimateText({ estimatedJobs: 914, lowerBound: 74, remainingWork: 'estimated' });
    expect(estimated).toContain('About 914 more analysis jobs (at least 74), extrapolated');
    expect(estimated).toContain('can be low');
    expect(estimated).toContain('run to completion with a hard cap');
    const unknown = continuationEstimateText({
      estimatedJobs: 3,
      lowerBound: 3,
      unknown: true,
      remainingWork: 'unknown',
    });
    expect(unknown).toMatch(/^Remaining work is unknown: at least 3 more analysis jobs/);
    expect(unknown).not.toContain('About');
  });

  it('suggests a hard cap with room for several times the estimate', () => {
    // 400 used + 3 x 914 = 3142, rounded up to 3200.
    expect(suggestedRunToCompletionCap(outcome(), { estimatedJobs: 914 })).toBe(3200);
    // Without an estimate: 3 x the 74 unstarted units, at least 100 more.
    expect(suggestedRunToCompletionCap(outcome(), null)).toBe(700);
    expect(suggestedRunToCompletionCap(outcome({ notStarted: 1 }), null)).toBe(500);
  });
});

describe('assessment refresh offer', () => {
  const completed = (refresh, jobLimit = 300) => ({ status: 'completed', configuration: { jobLimit }, refresh });

  it('offers a refresh with a limit above the jobs already run', () => {
    const offer = assessmentRefreshOffer(completed({ available: true, newFindings: 40, modelJobs: 2200 }));
    expect(offer).toMatchObject({ available: true, newFindings: 40, modelJobs: 2200, suggestedLimit: 2340 });
    expect(refreshLimitError('2200', offer)).toMatch(/above 2200/);
    expect(refreshLimitError('6000', offer)).toMatch(/1 to 5000/);
    expect(refreshLimitError('2340', offer)).toBeNull();
  });

  it('caps the suggestion at 5000 and keeps a larger existing limit', () => {
    expect(
      assessmentRefreshOffer(completed({ available: true, newFindings: 10, modelJobs: 4990 })).suggestedLimit
    ).toBe(5000);
    expect(
      assessmentRefreshOffer(completed({ available: true, newFindings: 1, modelJobs: 10 }, 900)).suggestedLimit
    ).toBe(900);
  });

  it('explains why a completed assessment cannot be refreshed and hides otherwise', () => {
    expect(
      assessmentRefreshOffer(completed({ available: false, reason: 'Member scan(s) 52 are not completed.' }))
    ).toEqual({
      available: false,
      reason: 'Member scan(s) 52 are not completed.',
    });
    expect(assessmentRefreshOffer({ status: 'running', refresh: { available: false, reason: 'x' } })).toBeNull();
    expect(assessmentRefreshOffer({ status: 'completed' })).toBeNull();
  });
});

describe('failed unit retry', () => {
  const units = [
    { unit_id: 'a', status: 'failed' },
    { unit_id: 'b', status: 'refused' },
    { unit_id: 'c', status: 'failed' },
    { unit_id: 'd', status: 'not_started' },
  ];

  it('is offered for completed or stopped scans with failed units; refused units do not count', () => {
    expect(failedUnitRetryOffer({ status: 'completed', incomplete_units: units })).toEqual({ failed: 2 });
    expect(failedUnitRetryOffer({ status: 'stopped', incomplete_units: units })).toEqual({ failed: 2 });
    expect(failedUnitRetryOffer({ status: 'running', incomplete_units: units })).toBeNull();
    expect(failedUnitRetryOffer({ status: 'completed', incomplete_units: [units[1]] })).toBeNull();
    expect(failedUnitRetryOffer({ status: 'completed' })).toBeNull();
  });

  it('words the preview, naming the refused units it will not retry', () => {
    expect(failedUnitRetryText(null)).toBeNull();
    expect(failedUnitRetryText({ retryable: 2, refused: 1 })).toBe(
      '2 units given up after their retries run again, with what they lead to. 1 unit was refused by the provider ' +
        'and will not be retried. Completed work is not repeated.'
    );
    expect(failedUnitRetryText({ retryable: 0, refused: 3 })).toBe(
      'No failed unit can be retried. 3 units were refused by the provider and will not be retried.'
    );
  });
});
