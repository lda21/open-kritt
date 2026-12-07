import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api, apiErrorMessages } from '../api/client.js';
import { Button, StatusBadge } from './ui.jsx';
import { Field, FieldError, Input } from './formControls.jsx';
import { useModalDialog } from '../lib/useModalDialog.js';
import {
  TOOL_FORMATS,
  assessmentControls,
  assessmentPhase,
  confirmationFor,
  canRelaunch,
  isCancelled,
  relaunchPlan,
} from '../lib/assessmentLaunch.js';
import { codexAccessProgramLabel, selectableCodexAccessPrograms } from '../lib/codexAccessPrograms.js';
import { configuredModelCatalog } from '../lib/modelProviders.js';

const MAX_TOOL_FILE_BYTES = 10 * 1024 * 1024;
const PHASES = [
  ['scanning', 'Scanning'],
  ['assessing', 'Assessing'],
  ['done', 'Done'],
];
const cardStyle = {
  border: '1px solid var(--border)',
  borderRadius: 12,
  background: 'var(--surface)',
  padding: '14px 16px',
  marginBottom: 16,
};
const titleStyle = { fontSize: 11, fontWeight: 600, letterSpacing: '0.06em', color: 'var(--text-3)', marginBottom: 10 };
const thStyle = {
  textAlign: 'left',
  fontWeight: 500,
  fontSize: 11.5,
  color: 'var(--text-3)',
  padding: '7px 10px',
  borderBottom: '1px solid var(--border)',
  whiteSpace: 'nowrap',
};
const tdStyle = {
  padding: '8px 10px',
  borderBottom: '1px solid var(--border-2)',
  fontSize: 12.5,
  verticalAlign: 'top',
};

export function ConfirmDialog({ confirmation, busy, error, onConfirm, onClose }) {
  const dialogRef = useModalDialog(onClose);
  return (
    <div
      onClick={onClose}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 60,
        background: 'rgba(0,0,0,.32)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 20,
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="assessment-confirm-title"
        tabIndex={-1}
        onClick={(e) => e.stopPropagation()}
        style={{
          width: 440,
          maxWidth: '100%',
          background: 'var(--surface)',
          border: '1px solid var(--border)',
          borderRadius: 8,
          boxShadow: '0 18px 50px rgba(0,0,0,.28)',
          padding: 20,
        }}
      >
        <div id="assessment-confirm-title" style={{ fontSize: 16, fontWeight: 600, marginBottom: 8 }}>
          {confirmation.title}
        </div>
        <div style={{ fontSize: 13, lineHeight: 1.55, color: 'var(--text-2)' }}>{confirmation.body}</div>
        {error && (
          <div role="alert" style={{ marginTop: 12, fontSize: 12.5, color: 'var(--fail)' }}>
            {error}
          </div>
        )}
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 9, marginTop: 18 }}>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Back
          </Button>
          <Button
            data-autofocus
            onClick={onConfirm}
            disabled={busy}
            style={confirmation.danger ? { background: 'var(--fail)', borderColor: 'var(--fail)' } : undefined}
          >
            {busy ? 'Working…' : confirmation.confirm}
          </Button>
        </div>
      </div>
    </div>
  );
}

/** Runs a confirmed group action and refreshes the page; state lives on the server, so it survives reloads. */
export function useAssessmentAction(assessment, onChanged) {
  const [pending, setPending] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const ask = (action, scan = null) => {
    setError(null);
    setPending({ action, scan, confirmation: confirmationFor(action, assessment, scan) });
  };
  const close = () => {
    if (!busy) setPending(null);
  };
  const confirm = async () => {
    if (!pending || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.assessmentAction(assessment.id, pending.action, pending.scan?.id);
      setPending(null);
      onChanged?.();
    } catch (failure) {
      setError(apiErrorMessages(failure).join(' '));
    } finally {
      setBusy(false);
    }
  };
  const dialog = pending ? (
    <ConfirmDialog confirmation={pending.confirmation} busy={busy} error={error} onConfirm={confirm} onClose={close} />
  ) : null;
  return { ask, dialog };
}

/** Body of the relaunch confirmation: what the new assessment will use. */
export function RelaunchSummary({ plan }) {
  const rows = [
    ['Name', plan.name],
    ['Revision', plan.shortCommit ? `${plan.revision} @ ${plan.shortCommit}` : plan.revision],
    ['Workflows', String(plan.workflowCount)],
    ['Model', plan.model],
    ['Access program', codexAccessProgramLabel(plan.codexAccessProgram)],
  ];
  return (
    <>
      <div style={{ marginBottom: 10 }}>
        A new assessment with new member scans on the same commit, workflows and settings. This assessment is not
        changed.
      </div>
      <dl style={{ display: 'grid', gridTemplateColumns: 'auto 1fr', gap: '4px 12px', margin: 0 }}>
        {rows.map(([label, value]) => (
          <div key={label} style={{ display: 'contents' }}>
            <dt style={{ color: 'var(--text-3)' }}>{label}</dt>
            <dd className={label === 'Revision' ? 'mono' : undefined} style={{ margin: 0, overflowWrap: 'anywhere' }}>
              {value}
            </dd>
          </div>
        ))}
      </dl>
    </>
  );
}

/** "Relaunch": confirm, create a new assessment from this one's stored launch, open it. */
export function RelaunchButton({ assessment }) {
  const navigate = useNavigate();
  const [plan, setPlan] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  if (!canRelaunch(assessment)) return null;

  const open = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    let selectable = [];
    try {
      const catalog = configuredModelCatalog(await api.modelCatalog());
      selectable = selectableCodexAccessPrograms(catalog, {
        model: assessment.model,
        model_provider: assessment.modelProvider,
        harness: assessment.harness,
      });
    } catch {
      // Without the catalog the summary shows the stored program; the server still applies its default.
    }
    setPlan(relaunchPlan(assessment, selectable));
    setBusy(false);
  };
  const close = () => {
    if (!busy) setPlan(null);
  };
  const confirm = async () => {
    if (!plan || busy) return;
    setBusy(true);
    setError(null);
    try {
      // Send the program shown so the new assessment uses exactly what was confirmed.
      const created = await api.relaunchAssessment(assessment.id, { codex_access_program: plan.codexAccessProgram });
      setPlan(null);
      navigate(`/assessments/${encodeURIComponent(created.id)}`);
    } catch (failure) {
      setError(apiErrorMessages(failure).join(' '));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button variant="ghost" disabled={busy && !plan} onClick={open}>
        Relaunch
      </Button>
      {plan && (
        <ConfirmDialog
          confirmation={{
            title: 'Relaunch this assessment?',
            body: <RelaunchSummary plan={plan} />,
            confirm: 'Relaunch',
          }}
          busy={busy}
          error={error}
          onConfirm={confirm}
          onClose={close}
        />
      )}
    </>
  );
}

export function PhaseSteps({ assessment }) {
  const phase = assessmentPhase(assessment);
  const index = PHASES.findIndex(([key]) => key === phase);
  return (
    <ol
      aria-label="Assessment phase"
      style={{ display: 'flex', gap: 6, listStyle: 'none', padding: 0, margin: 0, flexWrap: 'wrap' }}
    >
      {PHASES.map(([key, label], position) => {
        const current = position === index;
        const done = position < index || phase === 'done';
        return (
          <li
            key={key}
            aria-current={current ? 'step' : undefined}
            style={{
              fontSize: 12,
              padding: '4px 10px',
              borderRadius: 999,
              border: `1px solid ${current ? 'var(--accent)' : 'var(--border)'}`,
              color: current ? 'var(--accent)' : done ? 'var(--text-2)' : 'var(--text-3)',
              fontWeight: current ? 600 : 400,
            }}
          >
            {done && !current ? '✓ ' : ''}
            {label}
          </li>
        );
      })}
    </ol>
  );
}

export function ControlBar({ assessment, onAsk }) {
  const controls = assessmentControls(assessment);
  return (
    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
      {controls.canPause && (
        <Button variant="ghost" onClick={() => onAsk('pause')}>
          Pause
        </Button>
      )}
      {controls.canResume && <Button onClick={() => onAsk('resume')}>{controls.resumeLabel}</Button>}
      {controls.canCancel && (
        <Button variant="ghost" onClick={() => onAsk('cancel')} style={{ color: 'var(--fail)' }}>
          Cancel
        </Button>
      )}
    </div>
  );
}

function memberProgress(member) {
  if (member.status === 'completed') {
    if (member.analysisComplete === false || member.incompleteUnitCount) {
      return `completed · ${member.incompleteUnitCount ?? 'some'} unit${member.incompleteUnitCount === 1 ? '' : 's'} not analysed`;
    }
    return 'completed';
  }
  const parts = [];
  if (member.progressLabel) parts.push(member.progressLabel);
  else if (typeof member.progress === 'number') parts.push(`${Math.round(member.progress)}%`);
  if (member.jobsStarted) parts.push(`${member.jobsStarted}${member.jobLimit ? ` / ${member.jobLimit}` : ''} jobs`);
  if (member.activeJobCount) parts.push(`${member.activeJobCount} running`);
  return parts.join(' · ') || '—';
}

export function MemberScans({ assessment, onAsk }) {
  const members = assessment.members;
  if (members === null) {
    return (
      <div style={{ fontSize: 12.5, color: 'var(--text-3)' }}>
        Member scan details could not be loaded. Scans: {(assessment.scanIds || []).map((id) => `#${id}`).join(', ')}
      </div>
    );
  }
  if (!members?.length) return null;
  const deciding = assessment.status === 'needs_decision';
  // Shown below the table, so the choice stays visible on narrow screens.
  const blocking = deciding
    ? members.filter((member) => !member.excluded && ['failed', 'stopped'].includes(member.status))
    : [];
  return (
    <>
      <div style={{ overflowX: 'auto' }}>
        <table style={{ width: '100%', minWidth: 520, borderCollapse: 'collapse' }}>
          <thead>
            <tr>
              <th style={thStyle}>Scan</th>
              <th style={thStyle}>Workflow</th>
              <th style={thStyle}>Status</th>
              <th style={thStyle}>Progress</th>
            </tr>
          </thead>
          <tbody>
            {members.map((member) => {
              return (
                <tr key={member.id} style={member.excluded ? { opacity: 0.6 } : undefined}>
                  <td style={tdStyle}>
                    <Link
                      to={`/scans/${encodeURIComponent(member.id)}`}
                      className="mono"
                      style={{ color: 'var(--accent)' }}
                    >
                      #{member.id}
                    </Link>
                  </td>
                  <td className="mono" style={{ ...tdStyle, overflowWrap: 'anywhere' }}>
                    {member.workflowName || '—'}
                    {member.excluded && (
                      <div style={{ fontFamily: 'inherit', fontSize: 11.5, color: 'var(--text-3)' }}>
                        left out · reported as not analysed
                      </div>
                    )}
                  </td>
                  <td style={tdStyle}>
                    <StatusBadge status={member.status} size="sm" />
                  </td>
                  <td style={{ ...tdStyle, color: 'var(--text-2)' }}>{memberProgress(member)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {blocking.map((member) => (
        <div
          key={member.id}
          role="group"
          aria-label={`Decision for scan ${member.id}`}
          style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginTop: 12, fontSize: 13 }}
        >
          <span style={{ flex: '1 1 220px', minWidth: 0, overflowWrap: 'anywhere' }}>
            Scan <span className="mono">#{member.id}</span> ({member.workflowName || 'workflow'}) {member.status}:
          </span>
          <Button variant="ghost" onClick={() => onAsk('retry_scan', member)}>
            Retry
          </Button>
          <Button variant="ghost" onClick={() => onAsk('proceed_without', member)}>
            Proceed without
          </Button>
        </div>
      ))}
    </>
  );
}

function statusExplanation(assessment) {
  switch (assessment.status) {
    case 'waiting_for_scans':
      return 'The member scans are running. The assessment starts by itself once every scan has completed.';
    case 'needs_decision':
      return 'A member scan failed or was stopped. Retry it, or proceed without it; the report then lists that workflow as not analysed.';
    case 'stopped':
      if (isCancelled(assessment)) return 'Cancelled. Completed work is kept; resume to continue or delete it.';
      if (assessmentControls(assessment).resumeLabel === 'Start assessment') {
        return 'Not started yet. Import tool results if you have any, then click Start assessment.';
      }
      return assessmentPhase(assessment) === 'scanning'
        ? 'Paused while scanning. Resume queues the paused and stopped member scans again.'
        : 'Paused. Resume continues from the last completed job.';
    default:
      return null;
  }
}

export function LaunchPanel({ assessment, onChanged }) {
  const { ask, dialog } = useAssessmentAction(assessment, onChanged);
  const launch = assessment.configuration?.launch;
  const revision = launch?.revision;
  const commit = revision?.commit || assessment.commitSha;
  const explanation = statusExplanation(assessment);
  return (
    <div style={cardStyle} aria-label="Assessment run">
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap', marginBottom: 12 }}>
        <PhaseSteps assessment={assessment} />
        <ControlBar assessment={assessment} onAsk={ask} />
      </div>
      <div
        style={{ fontSize: 12.5, color: 'var(--text-2)', marginBottom: explanation ? 8 : 12, overflowWrap: 'anywhere' }}
      >
        Revision:{' '}
        {revision?.kind === 'local' ? (
          <span className="mono">local folder · snapshot per scan</span>
        ) : commit && /^[0-9a-f]{40,64}$/i.test(commit) ? (
          <>
            <span className="mono">{commit}</span>
            {revision?.ref && (
              <span>
                {' '}
                ({revision.refKind || 'ref'} {revision.ref})
              </span>
            )}
          </>
        ) : (
          <span>{commit ? <span className="mono">{commit}</span> : 'not recorded'}</span>
        )}
      </div>
      {explanation && (
        <div style={{ fontSize: 13, marginBottom: 12, color: 'var(--text)' }} role="status">
          {explanation}
        </div>
      )}
      <MemberScans assessment={assessment} onAsk={ask} />
      {dialog}
    </div>
  );
}

export function ToolImport({ assessment, onImported }) {
  const [form, setForm] = useState({ toolName: '', format: 'sarif', toolVersion: '', target: '' });
  const [file, setFile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [errors, setErrors] = useState([]);
  const [done, setDone] = useState(null);
  const controls = assessmentControls(assessment);
  const runs = assessment.toolRuns || [];
  const set = (patch) => setForm((current) => ({ ...current, ...patch }));
  const fileProblem = file && file.size > MAX_TOOL_FILE_BYTES ? 'The file is larger than 10 MiB.' : null;
  const canSubmit = controls.canImportTools && form.toolName.trim() && file && !fileProblem && !busy;

  const submit = async (event) => {
    event.preventDefault();
    if (!canSubmit) return;
    setBusy(true);
    setErrors([]);
    setDone(null);
    try {
      const content = await file.text();
      const run = await api.addAssessmentToolRun(assessment.id, {
        toolName: form.toolName.trim(),
        format: form.format,
        ...(form.toolVersion.trim() ? { toolVersion: form.toolVersion.trim() } : {}),
        ...(form.target.trim() ? { target: form.target.trim() } : {}),
        content,
      });
      setDone(`Imported ${run.toolName}: ${run.findingCount ?? 0} result${run.findingCount === 1 ? '' : 's'}.`);
      setFile(null);
      event.target.reset?.();
      onImported?.();
    } catch (failure) {
      setErrors(apiErrorMessages(failure));
    } finally {
      setBusy(false);
    }
  };

  if (!controls.canImportTools && !runs.length) return null;
  return (
    <div style={cardStyle}>
      <div style={titleStyle}>DETERMINISTIC TOOL RESULTS</div>
      {runs.length > 0 && (
        <ul style={{ margin: '0 0 12px', paddingLeft: 18, fontSize: 12.5, color: 'var(--text-2)' }}>
          {runs.map((run) => (
            <li key={run.id}>
              <span className="mono">{run.toolName}</span> · {run.inputFormat} · {run.findingCount} result
              {run.findingCount === 1 ? '' : 's'} · {run.status}
            </li>
          ))}
        </ul>
      )}
      {controls.canImportTools ? (
        <form onSubmit={submit} aria-label="Import tool results">
          <div
            className="create-scan-two-column"
            style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 10 }}
          >
            <Field label="tool name">
              <Input
                aria-label="Tool name"
                value={form.toolName}
                onChange={(e) => set({ toolName: e.target.value })}
                placeholder="semgrep"
              />
            </Field>
            <Field label="format">
              <select
                aria-label="Tool output format"
                value={form.format}
                onChange={(e) => set({ format: e.target.value })}
                style={{
                  width: '100%',
                  height: 38,
                  padding: '0 10px',
                  borderRadius: 8,
                  border: '1px solid var(--border)',
                  background: 'var(--surface)',
                  color: 'var(--text)',
                  font: 'inherit',
                  fontSize: 13,
                }}
              >
                {TOOL_FORMATS.map((format) => (
                  <option key={format} value={format}>
                    {format}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="version (optional)">
              <Input
                aria-label="Tool version"
                value={form.toolVersion}
                onChange={(e) => set({ toolVersion: e.target.value })}
              />
            </Field>
            <Field label="target (optional)">
              <Input aria-label="Tool target" value={form.target} onChange={(e) => set({ target: e.target.value })} />
            </Field>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <input
              type="file"
              aria-label="Tool output file"
              accept=".json,.sarif,application/json"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
              style={{ fontSize: 12.5, maxWidth: '100%' }}
            />
            <Button type="submit" disabled={!canSubmit}>
              {busy ? 'Importing…' : 'Import'}
            </Button>
          </div>
          {fileProblem && <FieldError>{fileProblem}</FieldError>}
          {errors.length > 0 && (
            <ul role="alert" style={{ margin: '8px 0 0', paddingLeft: 16, fontSize: 12.5, color: 'var(--fail)' }}>
              {errors.map((message) => (
                <li key={message}>{message}</li>
              ))}
            </ul>
          )}
          {done && (
            <div role="status" style={{ marginTop: 8, fontSize: 12.5, color: 'var(--text-2)' }}>
              {done}
            </div>
          )}
          <div style={{ marginTop: 8, fontSize: 11.5, color: 'var(--text-3)' }}>
            JSON output up to 10 MiB. Results can be added until the assessment starts collecting.
          </div>
        </form>
      ) : (
        <div style={{ fontSize: 12, color: 'var(--text-3)' }}>
          Tool results can only be added before the assessment starts collecting.
        </div>
      )}
    </div>
  );
}
