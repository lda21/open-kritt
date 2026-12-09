import { useState } from 'react';
import { api, apiErrorMessages } from '../api/client.js';
import { Button } from './ui.jsx';
import { Field, Input, Pills } from './formControls.jsx';
import { ConfirmDialog } from './AssessmentControls.jsx';
import {
  assessmentRefreshOffer,
  continuationEstimateText,
  continuationLimitError,
  failedUnitRetryOffer,
  failedUnitRetryText,
  refreshLimitError,
  suggestedContinuationLimit,
  suggestedRunToCompletionCap,
} from '../lib/jobLimits.js';

const RUN_TO_COMPLETION = 'complete';
const NEW_LIMIT = 'limit';

/**
 * "Continue scan (N not started)": run only the units the limit left unstarted, either up to a new
 * job limit or until no work remains, never past a hard cap.
 */
export function ContinueScanButton({ scan, onContinued }) {
  const outcome = scan?.jobLimitOutcome;
  const [open, setOpen] = useState(false);
  const [estimate, setEstimate] = useState(null);
  const [mode, setMode] = useState(NEW_LIMIT);
  const [limit, setLimit] = useState('');
  const [cap, setCap] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  if (!outcome?.continuable) return null;

  const start = async () => {
    setError(null);
    setEstimate(null);
    setMode(NEW_LIMIT);
    setLimit(String(suggestedContinuationLimit(outcome, null)));
    setCap(String(suggestedRunToCompletionCap(outcome, null)));
    setOpen(true);
    try {
      const preview = await api.scanContinuation(scan.id);
      setEstimate(preview?.estimate ?? null);
      if (preview?.estimate) {
        setLimit(String(suggestedContinuationLimit(outcome, preview.estimate)));
        setCap(String(suggestedRunToCompletionCap(outcome, preview.estimate)));
        // Without a known amount of work, running to completion under a cap is the honest default.
        if (preview.estimate.remainingWork && preview.estimate.remainingWork !== 'known') setMode(RUN_TO_COMPLETION);
      }
    } catch {
      // The estimate is advisory; the operator can still choose a limit.
    }
  };
  const confirm = async () => {
    if (busy) return;
    const toCompletion = mode === RUN_TO_COMPLETION;
    const value = toCompletion ? cap : limit;
    const invalid = continuationLimitError(value, outcome);
    if (invalid) {
      setError(invalid);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.continueScan(
        scan.id,
        toCompletion ? { runToCompletion: true, maxJobs: Number(value) } : { jobLimit: Number(value) }
      );
      setOpen(false);
      onContinued?.();
    } catch (failure) {
      setError(apiErrorMessages(failure).join(' '));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button variant="ghost" onClick={start}>
        Continue scan ({outcome.notStarted} not started)
      </Button>
      {open && (
        <ConfirmDialog
          confirmation={{
            title: 'Continue this scan?',
            confirm: 'Continue scan',
            body: (
              <>
                <p style={{ margin: '0 0 8px' }}>
                  Only the {outcome.notStarted} units the {outcome.limit}-job limit left unstarted run, with what they
                  lead to. Completed units and units that failed or were refused are not repeated.
                </p>
                <p style={{ margin: '0 0 10px' }}>{continuationEstimateText(estimate) ?? 'Estimating the cost…'}</p>
                <Pills
                  small
                  value={mode}
                  onChange={setMode}
                  options={[
                    [RUN_TO_COMPLETION, 'Run to completion'],
                    [NEW_LIMIT, 'Set a new job limit'],
                  ]}
                />
                {mode === RUN_TO_COMPLETION ? (
                  <Field label={`Hard cap: most jobs in total (includes the ${outcome.used} already started)`} small>
                    <Input
                      small
                      type="number"
                      min={(outcome.used ?? 0) + 1}
                      aria-label="Hard cap on total jobs"
                      value={cap}
                      onChange={(event) => setCap(event.target.value)}
                    />
                    <p style={{ margin: '6px 0 0', fontSize: 12, color: 'var(--text-3)' }}>
                      The scan runs until no work remains, including units discovered on the way, and stops at the cap
                      if it is reached first.
                    </p>
                  </Field>
                ) : (
                  <Field label={`New job limit (includes the ${outcome.used} jobs already started)`} small>
                    <Input
                      small
                      type="number"
                      min={(outcome.used ?? 0) + 1}
                      aria-label="New job limit"
                      value={limit}
                      onChange={(event) => setLimit(event.target.value)}
                    />
                  </Field>
                )}
              </>
            ),
          }}
          busy={busy}
          error={error}
          onConfirm={confirm}
          onClose={() => !busy && setOpen(false)}
        />
      )}
    </>
  );
}

/** "Retry failed units (N)": run the units a scan gave up on after their retries again; never refused ones. */
export function RetryFailedUnitsButton({ scan, onRetried }) {
  const offer = failedUnitRetryOffer(scan);
  const [open, setOpen] = useState(false);
  const [preview, setPreview] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  if (!offer) return null;

  const start = async () => {
    setError(null);
    setPreview(null);
    setOpen(true);
    try {
      setPreview(await api.scanFailedUnits(scan.id));
    } catch (failure) {
      setError(apiErrorMessages(failure).join(' '));
    }
  };
  const confirm = async () => {
    if (busy) return;
    if (preview && !preview.retryAllowed) {
      setError('No unit of this scan can be retried.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.retryFailedUnits(scan.id);
      setOpen(false);
      onRetried?.();
    } catch (failure) {
      setError(apiErrorMessages(failure).join(' '));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button variant="ghost" onClick={start}>
        Retry failed units ({offer.failed})
      </Button>
      {open && (
        <ConfirmDialog
          confirmation={{
            title: 'Retry the failed units?',
            confirm: 'Retry units',
            body: (
              <p style={{ margin: 0 }}>
                {failedUnitRetryText(preview) ?? 'Checking which units can be retried…'} The scan returns to the queue;
                its access program is checked again.
              </p>
            ),
          }}
          busy={busy}
          error={error}
          onConfirm={confirm}
          onClose={() => !busy && setOpen(false)}
        />
      )}
    </>
  );
}

/** "Refresh assessment": fold the findings member scans gained since the report, keeping earlier verdicts. */
export function RefreshAssessmentButton({ assessment, onRefreshed }) {
  const offer = assessmentRefreshOffer(assessment);
  const [open, setOpen] = useState(false);
  const [limit, setLimit] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  if (!offer) return null;
  if (!offer.available) {
    return (
      <Button variant="ghost" disabled title={offer.reason}>
        Refresh assessment
      </Button>
    );
  }

  const start = () => {
    setError(null);
    setLimit(String(offer.suggestedLimit));
    setOpen(true);
  };
  const confirm = async () => {
    if (busy) return;
    const invalid = refreshLimitError(limit, offer);
    if (invalid) {
      setError(invalid);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const body = Number(limit) === offer.currentLimit ? {} : { jobLimit: Number(limit) };
      await api.refreshAssessment(assessment.id, body);
      setOpen(false);
      onRefreshed?.();
    } catch (failure) {
      setError(apiErrorMessages(failure).join(' '));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button variant="ghost" onClick={start}>
        Refresh assessment ({offer.newFindings} new)
      </Button>
      {open && (
        <ConfirmDialog
          confirmation={{
            title: 'Refresh this assessment?',
            confirm: 'Refresh',
            body: (
              <>
                <p style={{ margin: '0 0 8px' }}>
                  {offer.newFindings} findings the member scans gained are de-duplicated, validated and ranked; only the
                  ASVS sections they touch are re-assessed and the report is regenerated with a refresh note. Existing
                  verdicts and ranks are kept. Work the job limit leaves undone is listed in the report.
                </p>
                <Field label={`Job limit (includes the ${offer.modelJobs} model jobs already run)`} small>
                  <Input
                    small
                    type="number"
                    min={offer.modelJobs + 1}
                    max={5000}
                    aria-label="Assessment job limit"
                    value={limit}
                    onChange={(event) => setLimit(event.target.value)}
                  />
                </Field>
              </>
            ),
          }}
          busy={busy}
          error={error}
          onConfirm={confirm}
          onClose={() => !busy && setOpen(false)}
        />
      )}
    </>
  );
}
