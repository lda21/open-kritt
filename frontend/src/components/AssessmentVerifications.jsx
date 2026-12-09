import { useEffect, useState } from 'react';
import { api, apiErrorMessages } from '../api/client.js';
import { useFetch } from '../lib/useFetch.js';
import { configuredModelCatalog, usesFreeTextModelInput } from '../lib/modelProviders.js';
import { codexAccessProgramLabel } from '../lib/codexAccessPrograms.js';
import {
  AGREEMENT_LABELS,
  MAX_JOBS,
  VERIFICATION_LEVELS,
  VERIFICATION_VERDICTS,
  agreementCounts,
  initialVerificationForm,
  isRunActive,
  levelAgreementCounts,
  levelShiftText,
  previewText,
  resultsQuery,
  runProgressText,
  secondLevelText,
  selectableModels,
  selectablePrograms,
  selectableProviders,
  toggled,
  verdictLabel,
  verificationFormErrors,
  verificationRequestBody,
} from '../lib/verifications.js';
import { ConfirmDialog } from './AssessmentControls.jsx';
import { Field, Input } from './formControls.jsx';
import { Button, EmptyState, ErrorState, Spinner, StatusBadge } from './ui.jsx';

const selectStyle = {
  width: '100%',
  height: 34,
  padding: '0 10px',
  borderRadius: 7,
  border: '1px solid var(--border)',
  background: 'var(--surface)',
  color: 'var(--text)',
};

function CheckboxGroup({ label, options, values, onChange, labelFor = (value) => value }) {
  return (
    <fieldset style={{ border: 'none', padding: 0, margin: '0 0 10px' }}>
      <legend style={{ fontSize: 12, color: 'var(--text-2)', marginBottom: 4 }}>{label}</legend>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 12px' }}>
        {options.map((option) => (
          <label key={option} style={{ fontSize: 12.5, display: 'flex', gap: 4, alignItems: 'center' }}>
            <input
              type="checkbox"
              checked={values.includes(option)}
              onChange={() => onChange(toggled(values, option, options))}
            />
            {labelFor(option)}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

/** The form of the "Verify with a second model" dialog. */
export function VerificationForm({ form, setForm, catalog }) {
  const providers = selectableProviders(catalog);
  const freeText = form.modelProvider && usesFreeTextModelInput(catalog, form.modelProvider);
  const models = form.modelProvider ? selectableModels(catalog, form.modelProvider) : [];
  const programs = selectablePrograms(catalog, form);
  const update = (patch) => setForm((current) => ({ ...current, ...patch }));
  return (
    <div>
      <Field label="Provider of the second model" small>
        <select
          aria-label="Second model provider"
          style={selectStyle}
          value={form.modelProvider}
          onChange={(event) => update({ modelProvider: event.target.value, model: '', accessProgram: '' })}
        >
          <option value="">Choose a provider…</option>
          {providers.map((provider) => (
            <option key={provider} value={provider}>
              {provider}
            </option>
          ))}
        </select>
      </Field>
      {form.modelProvider && (
        <Field label="Second model" small>
          {freeText ? (
            <Input
              small
              aria-label="Second model"
              value={form.model}
              placeholder="Exact model id"
              onChange={(event) => update({ model: event.target.value })}
            />
          ) : (
            <select
              aria-label="Second model"
              style={selectStyle}
              value={form.model}
              onChange={(event) => update({ model: event.target.value, accessProgram: '' })}
            >
              <option value="">Choose a model…</option>
              {models.map((model) => (
                <option key={model.id} value={model.id}>
                  {model.label || model.id}
                </option>
              ))}
            </select>
          )}
        </Field>
      )}
      {form.modelProvider === 'codex' && form.model && (
        <Field label="Codex access program" small>
          <select
            aria-label="Second model access program"
            style={selectStyle}
            value={form.accessProgram}
            onChange={(event) => update({ accessProgram: event.target.value })}
          >
            <option value="">Standard (provider default)</option>
            {programs.map((program) => (
              <option key={program} value={program}>
                {codexAccessProgramLabel(program)}
              </option>
            ))}
          </select>
        </Field>
      )}
      <CheckboxGroup
        label="Impact levels"
        options={VERIFICATION_LEVELS}
        values={form.impactLevels}
        onChange={(impactLevels) => update({ impactLevels })}
      />
      <CheckboxGroup
        label="Primary verdicts"
        options={VERIFICATION_VERDICTS}
        values={form.verdicts}
        onChange={(verdicts) => update({ verdicts })}
        labelFor={verdictLabel}
      />
      <Field label={`Max jobs (at most ${MAX_JOBS})`} small>
        <Input
          small
          type="number"
          min={1}
          max={MAX_JOBS}
          aria-label="Max verification jobs"
          value={form.maxJobs}
          onChange={(event) => update({ maxJobs: event.target.value })}
        />
      </Field>
    </div>
  );
}

/** "Verify with a second model": choose, preview the count, then start. */
export function VerifyFindingsButton({ assessment, onStarted }) {
  const [open, setOpen] = useState(false);
  const [catalog, setCatalog] = useState({});
  const [form, setForm] = useState(initialVerificationForm);
  const [preview, setPreview] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  // A preview is only valid for the form it was made for.
  useEffect(() => setPreview(null), [form]);
  if (assessment?.status !== 'completed' || !assessment?.hasReport) return null;

  const start = async () => {
    setForm(initialVerificationForm());
    setPreview(null);
    setError(null);
    setOpen(true);
    try {
      setCatalog(configuredModelCatalog(await api.modelCatalog()));
    } catch (failure) {
      setError(apiErrorMessages(failure).join(' '));
    }
  };
  const blocked = Boolean(preview && (preview.exceedsLimit || !preview.matched || preview.blocker));
  const confirm = async () => {
    if (busy) return;
    const problems = verificationFormErrors(form, assessment);
    if (problems.length) {
      setError(problems.join(' '));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      if (!preview || blocked) {
        setPreview(await api.previewVerificationRun(assessment.id, verificationRequestBody(form)));
      } else {
        await api.createVerificationRun(assessment.id, verificationRequestBody(form, preview.matched));
        setOpen(false);
        onStarted?.();
      }
    } catch (failure) {
      setError(apiErrorMessages(failure).join(' '));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button variant="ghost" onClick={start}>
        Verify with a second model
      </Button>
      {open && (
        <ConfirmDialog
          confirmation={{
            title: 'Independent verification by a second model',
            confirm: !preview ? 'Preview' : blocked ? 'Preview again' : `Verify ${preview.matched} findings`,
            body: (
              <>
                <p style={{ margin: '0 0 10px' }}>
                  A second model validates the selected canonical findings again with the same contract. Its verdicts
                  are shown next to the original ones; the assessment&apos;s verdicts, severities, ranks and report
                  findings do not change.
                </p>
                <VerificationForm form={form} setForm={setForm} catalog={catalog} />
                {preview && (
                  <p role="status" style={{ margin: '10px 0 0', fontWeight: 600 }}>
                    {preview.blocker || previewText(preview)}
                  </p>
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

export function AgreementBadge({ agreement, status }) {
  if (!agreement) {
    return <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{status === 'completed' ? '—' : status}</span>;
  }
  const color =
    agreement === 'agree' ? 'var(--pass, #2e7d32)' : agreement === 'disagree' ? 'var(--fail)' : 'var(--text-2)';
  return <span style={{ fontSize: 12, fontWeight: 600, color }}>{AGREEMENT_LABELS[agreement] ?? agreement}</span>;
}

export function RunCard({ run, onAction, busy }) {
  const counts = agreementCounts(run);
  const levels = levelAgreementCounts(run);
  const shifts = levelShiftText(run);
  return (
    <div style={{ border: '1px solid var(--border)', borderRadius: 8, padding: 12, marginBottom: 10 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
        <div style={{ fontSize: 13 }}>
          <strong>Run #{run.id}</strong> <StatusBadge status={run.status} size="sm" />{' '}
          <span className="mono">
            {run.modelProvider} / {run.model}
            {run.accessProgram ? ` (${codexAccessProgramLabel(run.accessProgram)})` : ''}
          </span>
        </div>
        <div style={{ display: 'flex', gap: 6 }}>
          {isRunActive(run) && (
            <Button variant="ghost" disabled={busy} onClick={() => onAction(run, 'stop')}>
              Stop
            </Button>
          )}
          {(run.status === 'stopped' || run.status === 'failed') && (
            <Button variant="ghost" disabled={busy} onClick={() => onAction(run, 'resume')}>
              Resume
            </Button>
          )}
        </div>
      </div>
      <div style={{ fontSize: 12.5, color: 'var(--text-2)', marginTop: 6 }}>
        Levels {run.filter.impactLevels.join(', ')} · verdicts {run.filter.verdicts.map(verdictLabel).join(', ')} ·{' '}
        {runProgressText(run)} · agree {counts.agree} · disagree {counts.disagree} · inconclusive {counts.inconclusive}
      </div>
      <div style={{ fontSize: 12.5, color: 'var(--text-2)', marginTop: 4 }}>
        Level: same {levels.same} · higher {levels.higher} · lower {levels.lower} · n/a {levels['n/a']}
        {shifts ? ` · ${shifts}` : ''}
      </div>
      {run.error && <div style={{ fontSize: 12.5, color: 'var(--fail)', marginTop: 6 }}>{run.error}</div>}
    </div>
  );
}

export function ResultsTable({ items }) {
  if (!items.length) return <EmptyState title="No second opinions yet" />;
  return (
    <table style={{ width: '100%', fontSize: 12.5, borderCollapse: 'collapse' }}>
      <thead>
        <tr style={{ textAlign: 'left', color: 'var(--text-2)' }}>
          <th>Finding</th>
          <th>Level</th>
          <th>Original verdict</th>
          <th>Second opinion</th>
          <th>Agreement</th>
          <th>Second level</th>
          <th>Run</th>
        </tr>
      </thead>
      <tbody>
        {items.map((item) => (
          <tr key={item.id} style={{ borderTop: '1px solid var(--border)' }}>
            <td style={{ padding: '6px 4px' }}>
              <span className="mono">#{item.findingId}</span> {item.finding?.title || ''}
            </td>
            <td>{item.originalImpactLevel || 'unrated'}</td>
            <td>{verdictLabel(item.originalVerdict)}</td>
            <td title={item.verdictReasoning || ''}>{item.verdict ? verdictLabel(item.verdict) : item.status}</td>
            <td>
              <AgreementBadge agreement={item.agreement} status={item.status} />
              {item.majorDisagreement ? ' (major)' : ''}
            </td>
            <td title={item.levelRationale || item.levelIssue || ''}>{secondLevelText(item)}</td>
            <td className="mono">#{item.runId}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** The "Second opinions" tab: runs with their progress, and results with a disagreement filter. */
export function VerificationsTab({ assessment }) {
  const [disagreementsOnly, setDisagreementsOnly] = useState(false);
  const [levelDiffersOnly, setLevelDiffersOnly] = useState(false);
  const [actionError, setActionError] = useState(null);
  const [busy, setBusy] = useState(false);
  const runs = useFetch(() => api.verificationRuns(assessment.id), [assessment.id], { pollMs: 5000 });
  const results = useFetch(
    () => api.findingVerifications(assessment.id, resultsQuery({ disagreementsOnly, levelDiffersOnly })),
    [assessment.id, disagreementsOnly, levelDiffersOnly],
    { pollMs: 5000 }
  );
  const onAction = async (run, action) => {
    setBusy(true);
    setActionError(null);
    try {
      await api.verificationRunAction(assessment.id, run.id, action);
      runs.reload();
    } catch (failure) {
      setActionError(apiErrorMessages(failure).join(' '));
    } finally {
      setBusy(false);
    }
  };
  if (runs.loading && !runs.data) return <Spinner />;
  if (runs.error && !runs.data) return <ErrorState error={runs.error} onRetry={runs.reload} />;
  const items = runs.data?.items || [];
  return (
    <div>
      <p style={{ fontSize: 13, color: 'var(--text-2)', marginTop: 0 }}>
        Second opinions from independent verification runs. They are shown next to the original verdicts and never
        change them.
      </p>
      {actionError && <div style={{ color: 'var(--fail)', fontSize: 12.5, marginBottom: 8 }}>{actionError}</div>}
      {items.length === 0 ? (
        <EmptyState title="No verification runs" sub="Use “Verify with a second model” to start one." />
      ) : (
        items.map((run) => <RunCard key={run.id} run={run} onAction={onAction} busy={busy} />)
      )}
      {items.length > 0 && (
        <>
          <div style={{ display: 'flex', gap: 18, margin: '14px 0 8px' }}>
            <label style={{ display: 'flex', gap: 6, alignItems: 'center', fontSize: 13 }}>
              <input
                type="checkbox"
                checked={disagreementsOnly}
                onChange={(event) => setDisagreementsOnly(event.target.checked)}
              />
              Disagreements only
            </label>
            <label style={{ display: 'flex', gap: 6, alignItems: 'center', fontSize: 13 }}>
              <input
                type="checkbox"
                checked={levelDiffersOnly}
                onChange={(event) => setLevelDiffersOnly(event.target.checked)}
              />
              Level differs
            </label>
          </div>
          {results.error && !results.data ? (
            <ErrorState error={results.error} onRetry={results.reload} />
          ) : (
            <ResultsTable items={results.data?.items || []} />
          )}
        </>
      )}
    </div>
  );
}
