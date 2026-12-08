import { useState } from 'react';
import { api, apiErrorMessages } from '../api/client.js';
import { Button } from './ui.jsx';
import { Field, Input } from './formControls.jsx';
import { ConfirmDialog } from './AssessmentControls.jsx';
import {
  assessmentRefreshOffer,
  continuationEstimateText,
  continuationLimitError,
  refreshLimitError,
  suggestedContinuationLimit,
} from '../lib/jobLimits.js';

/** "Continue scan (N not started)": raise the job limit and run only the units the limit left unstarted. */
export function ContinueScanButton({ scan, onContinued }) {
  const outcome = scan?.jobLimitOutcome;
  const [open, setOpen] = useState(false);
  const [estimate, setEstimate] = useState(null);
  const [limit, setLimit] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  if (!outcome?.continuable) return null;

  const start = async () => {
    setError(null);
    setEstimate(null);
    setLimit(String(suggestedContinuationLimit(outcome, null)));
    setOpen(true);
    try {
      const preview = await api.scanContinuation(scan.id);
      setEstimate(preview?.estimate ?? null);
      if (preview?.estimate) setLimit(String(suggestedContinuationLimit(outcome, preview.estimate)));
    } catch {
      // The estimate is advisory; the operator can still choose a limit.
    }
  };
  const confirm = async () => {
    if (busy) return;
    const invalid = continuationLimitError(limit, outcome);
    if (invalid) {
      setError(invalid);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.continueScan(scan.id, Number(limit));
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
