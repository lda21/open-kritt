import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { api, apiErrorMessages } from '../api/client.js';
import { usePageChrome } from '../context/ui.jsx';
import { Spinner, ErrorState, Button, StatusBadge } from '../components/ui.jsx';
import ModelConfiguration, {
  modelConfigurationForCatalog,
  modelConfigurationIsValid,
} from '../components/ModelConfiguration.jsx';
import CodexAccessProgramSelect from '../components/CodexAccessProgramSelect.jsx';
import RepositoryRevisionInput, { IDLE_REVISION, pinnedCommit } from '../components/RepositoryRevisionInput.jsx';
import { Field, FieldError, Input, Label, Pills } from '../components/formControls.jsx';
import {
  codexAccessProgramLabel,
  defaultedCodexAccessProgram,
  selectableCodexAccessPrograms,
} from '../lib/codexAccessPrograms.js';
import { configuredModelCatalog, configuredModelProviders } from '../lib/modelProviders.js';
import { requiredScanExtraKeys } from '../lib/scanExtras.js';
import { isValidRemoteRepo } from '../lib/repositoryInput.js';
import { useUnsavedChangesPrompt } from '../lib/useUnsavedChangesPrompt.js';
import {
  DEFAULT_ASSESSMENT_JOB_LIMIT,
  DEFAULT_ATTACKER_MODEL,
  DEFAULT_SCAN_JOB_LIMIT,
  EMPTY_DEPLOYMENT,
  EXPOSURE_OPTIONS,
  baseWorkflowName,
  buildExistingPayload,
  buildLaunchPayload,
  groupScansByRevision,
  isPortfolioWorkflow,
  isPositiveIntegerText,
  neutralPreset,
  duplicateVersionNames,
  orderedWorkflows,
  portfolioWorkflowIds,
  splitWorkflowVersions,
  scanGroupKey,
  scanSelectionProblem,
} from '../lib/assessmentLaunch.js';

const textareaStyle = {
  width: '100%',
  minHeight: 70,
  padding: 10,
  border: '1px solid var(--border)',
  borderRadius: 8,
  background: 'var(--surface)',
  color: 'var(--text)',
  fontSize: 13,
  lineHeight: 1.5,
  outline: 'none',
  resize: 'vertical',
  font: 'inherit',
};
const selectStyle = {
  width: '100%',
  height: 38,
  padding: '0 10px',
  borderRadius: 8,
  border: '1px solid var(--border)',
  background: 'var(--surface)',
  color: 'var(--text)',
  font: 'inherit',
  fontSize: 13,
};

export function initialAssessmentForm(source = 'new') {
  return {
    source,
    repoKind: 'remote',
    repoUrl: '',
    repoLocal: '',
    commit_sha: '',
    refKind: 'branch',
    ref: '',
    revision: IDLE_REVISION,
    name: '',
    asvsLevel: '2',
    deployment: { ...EMPTY_DEPLOYMENT },
    attackerModel: DEFAULT_ATTACKER_MODEL,
    model: '',
    model_provider: '',
    harness: '',
    thinking_effort: 'medium',
    codex_access_program: null, // null: not chosen yet, preselect the preferred program
    workflowIds: null,
    neutralPreset: true,
    postScriptId: '',
    rankerId: '',
    scanJobLimit: DEFAULT_SCAN_JOB_LIMIT,
    extra: {},
    assessmentJobLimit: DEFAULT_ASSESSMENT_JOB_LIMIT,
    assessmentRankerId: '',
    existingScanIds: [],
    importToolsFirst: false,
  };
}

/** What still blocks submitting the form, or null. */
export function launchBlocker(form, refs, { modelValid, missingExtra = [] }) {
  if (!form.name.trim()) return 'Enter a name';
  if (form.source === 'new') {
    if (form.repoKind === 'remote') {
      if (!form.repoUrl.trim()) return 'Enter a repository';
      if (!isValidRemoteRepo(form.repoUrl.trim())) return 'Fix the repository';
      if (!pinnedCommit(form))
        return form.revision?.status === 'resolving' ? 'Resolving revision…' : 'Choose a revision';
    } else if (!form.repoLocal) return 'Select a local repository';
    if (!form.workflowIds?.length) return 'Select at least one workflow';
    if (form.neutralPreset && !neutralPreset(refs).ready) return 'Neutral preset unavailable';
    if (!form.neutralPreset && (!form.postScriptId || !form.rankerId)) return 'Choose a post-script and ranker';
    if (!isPositiveIntegerText(form.scanJobLimit)) return 'Fix the scan job limit';
    if (missingExtra.length) return `Fill ${missingExtra.length} required extra`;
  } else if (!form.existingScanIds.length) return 'Select completed scans';
  if (!isPositiveIntegerText(form.assessmentJobLimit, 5000)) return 'Fix the assessment job limit';
  if (!modelValid) return 'Complete the model configuration';
  return null;
}

export default function NewAssessment() {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const source = params.get('source') === 'existing' ? 'existing' : 'new';
  usePageChrome(
    [
      { label: 'Assessments', to: '/assessments' },
      { label: 'New assessment', active: true },
    ],
    null,
    []
  );
  const [refData, setRefData] = useState(null);
  const [loadError, setLoadError] = useState(null);
  const [catalogError, setCatalogError] = useState(null);
  const [form, setForm] = useState(() => initialAssessmentForm(source));
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [serverErrors, setServerErrors] = useState([]);
  const { allow } = useUnsavedChangesPrompt(dirty && !saving);

  useEffect(() => {
    Promise.all([
      api.workflows(),
      api.postScripts(),
      api.severityRankers(),
      api.localRepos(),
      api.modelProviders(),
      api.modelCatalog().then(
        (catalog) => ({ catalog, error: null }),
        (error) => ({ catalog: null, error })
      ),
      api.scanPage({ status: 'completed', page: 1, pageSize: 100 }),
    ])
      .then(([workflows, postScripts, severityRankers, localRepos, providers, catalogResult, scans]) => {
        const modelProviders = configuredModelProviders(providers);
        const modelCatalog = configuredModelCatalog(catalogResult.catalog);
        setCatalogError(catalogResult.error);
        setRefData({
          workflows,
          postScripts,
          severityRankers,
          localRepos: localRepos || [],
          modelProviders,
          modelCatalog,
          completedScans: scans?.items || [],
        });
        setForm((current) => ({
          ...current,
          ...modelConfigurationForCatalog(current, modelProviders, modelCatalog),
          workflowIds: current.workflowIds ?? portfolioWorkflowIds(workflows),
        }));
      })
      .catch(setLoadError);
  }, []);

  useEffect(() => {
    setForm((current) => (current.source === source ? current : { ...current, source }));
  }, [source]);

  const workflows = useMemo(() => orderedWorkflows(refData?.workflows), [refData?.workflows]);
  const groups = useMemo(() => groupScansByRevision(refData?.completedScans), [refData?.completedScans]);

  if (loadError)
    return (
      <div style={{ padding: 30 }}>
        <ErrorState error={loadError} />
      </div>
    );
  if (!refData)
    return (
      <div style={{ padding: 30 }}>
        <Spinner />
      </div>
    );

  const set = (patch) => {
    setDirty(true);
    setForm((current) => ({ ...current, ...patch }));
  };
  const setDeployment = (key, value) => set({ deployment: { ...form.deployment, [key]: value } });
  const preset = neutralPreset(refData);
  const selectedWorkflows = workflows.filter((workflow) => form.workflowIds?.includes(String(workflow.id)));
  const postScriptIds = form.neutralPreset
    ? preset.postScript
      ? [preset.postScript.id]
      : []
    : form.postScriptId
      ? [form.postScriptId]
      : [];
  const expectedExtra = [
    ...new Set(
      selectedWorkflows.flatMap((workflow) => requiredScanExtraKeys(workflow, refData.postScripts, postScriptIds))
    ),
  ];
  const missingExtra = expectedExtra.filter((key) => !(form.extra[key] || '').trim());
  const modelForm = { ...form, post_processing_model_override: false, model_overrides: {} };
  const selectablePrograms = selectableCodexAccessPrograms(refData.modelCatalog, modelForm);
  const codexAccessProgram = defaultedCodexAccessProgram(form.codex_access_program, selectablePrograms);
  const modelValid = modelConfigurationIsValid(form, refData.modelProviders, refData.modelCatalog);
  const blocker = launchBlocker(form, refData, { modelValid, missingExtra });
  const portfolioIds = portfolioWorkflowIds(refData.workflows);

  const toggleWorkflow = (id) => {
    const key = String(id);
    const current = form.workflowIds || [];
    set({ workflowIds: current.includes(key) ? current.filter((item) => item !== key) : [...current, key] });
  };
  const selectedGroup = form.existingScanIds.length
    ? scanGroupKey(refData.completedScans.find((scan) => String(scan.id) === form.existingScanIds[0]) || {})
    : null;
  const toggleScan = (scan) => {
    const id = String(scan.id);
    const current = form.existingScanIds;
    set({ existingScanIds: current.includes(id) ? current.filter((item) => item !== id) : [...current, id] });
  };

  const submit = async () => {
    if (blocker || saving) return;
    setSaving(true);
    setServerErrors([]);
    try {
      const created =
        form.source === 'new'
          ? await api.launchAssessment(buildLaunchPayload(form, refData, codexAccessProgram))
          : await api.createAssessment(buildExistingPayload(form, codexAccessProgram));
      allow();
      navigate(`/assessments/${encodeURIComponent(created.id)}`);
    } catch (error) {
      setServerErrors(apiErrorMessages(error));
      setSaving(false);
    }
  };

  let step = 0;
  const label = (text, extra = null) => {
    step += 1;
    return (
      <Label>
        {step} · {text}
        {extra && <span style={{ textTransform: 'none', letterSpacing: 0, color: 'var(--text-3)' }}> · {extra}</span>}
      </Label>
    );
  };

  return (
    <div
      className="create-scan-page"
      style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0 }}
    >
      <div className="create-scan-body" style={{ flex: 1, overflowY: 'auto', padding: '30px 32px' }}>
        <div className="create-scan-content" style={{ maxWidth: 780 }}>
          <div style={{ fontSize: 25, fontWeight: 600, letterSpacing: '-0.02em' }}>New assessment</div>
          <div style={{ fontSize: 14, color: 'var(--text-2)', margin: '3px 0 20px' }}>
            {form.source === 'new'
              ? 'Scan one repository revision with the assessment portfolio, then combine the scans into one verified OWASP ASVS report. The assessment starts by itself once every scan has finished.'
              : 'Combine completed scans of one repository revision into one verified OWASP ASVS report.'}
          </div>

          <Pills
            value={form.source}
            onChange={(value) => setParams(value === 'existing' ? { source: 'existing' } : {})}
            options={[
              ['new', 'Run new scans'],
              ['existing', 'Use existing scans'],
            ]}
          />

          {form.source === 'new' ? (
            <>
              {label('REPOSITORY & REVISION')}
              <div style={{ marginBottom: 24 }}>
                <RepositoryRevisionInput value={form} onChange={set} localRepos={refData.localRepos} pinRevision />
              </div>
            </>
          ) : (
            <>
              {label('COMPLETED SCANS', 'same repository and commit')}
              <ExistingScans
                groups={groups}
                selected={form.existingScanIds}
                selectedGroup={selectedGroup}
                onToggle={toggleScan}
              />
            </>
          )}

          {label('NAME & STANDARD')}
          <div
            className="create-scan-two-column"
            style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 12, marginBottom: 24 }}
          >
            <Field label="name">
              <Input
                aria-label="Assessment name"
                value={form.name}
                onChange={(e) => set({ name: e.target.value })}
                placeholder="Orders service, release 4.2"
              />
            </Field>
            <Field label="ASVS level">
              <select
                aria-label="ASVS level"
                value={form.asvsLevel}
                onChange={(e) => set({ asvsLevel: e.target.value })}
                style={selectStyle}
              >
                <option value="1">Level 1 (70 requirements)</option>
                <option value="2">Level 2 (253 requirements)</option>
                <option value="3">Level 3 (345 requirements)</option>
              </select>
            </Field>
          </div>

          {label('DEPLOYMENT & ARCHITECTURE', 'facts the agents should not guess')}
          <div
            className="create-scan-two-column"
            style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 12 }}
          >
            <Field label="exposure">
              <select
                aria-label="Exposure"
                value={form.deployment.exposure}
                onChange={(e) => setDeployment('exposure', e.target.value)}
                style={selectStyle}
              >
                {EXPOSURE_OPTIONS.map(([value, text]) => (
                  <option key={value} value={value}>
                    {text}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="authentication mechanism">
              <Input
                aria-label="Authentication mechanism"
                value={form.deployment.authentication}
                onChange={(e) => setDeployment('authentication', e.target.value)}
                placeholder="OpenID Connect via the company identity provider"
              />
            </Field>
            <Field label="data sensitivity">
              <Input
                aria-label="Data sensitivity"
                value={form.deployment.data_sensitivity}
                onChange={(e) => setDeployment('data_sensitivity', e.target.value)}
                placeholder="Customer personal data, payment references"
              />
            </Field>
            <Field label="hosting">
              <Input
                aria-label="Hosting"
                value={form.deployment.hosting}
                onChange={(e) => setDeployment('hosting', e.target.value)}
                placeholder="Kubernetes behind a WAF; TLS ends at the load balancer"
              />
            </Field>
          </div>
          <div style={{ display: 'grid', gap: 12, marginBottom: 12 }}>
            <Field label="trust boundaries">
              <textarea
                aria-label="Trust boundaries"
                value={form.deployment.trust_boundaries}
                onChange={(e) => setDeployment('trust_boundaries', e.target.value)}
                placeholder="Which callers are trusted, which components talk to each other, what is internal only"
                style={textareaStyle}
              />
            </Field>
            <Field label="notes">
              <textarea
                aria-label="Deployment notes"
                value={form.deployment.notes}
                onChange={(e) => setDeployment('notes', e.target.value)}
                placeholder="Production environment selection, files that are local-only, anything else"
                style={textareaStyle}
              />
            </Field>
            <Field label="attacker model">
              <textarea
                aria-label="Attacker model"
                value={form.attackerModel}
                onChange={(e) => set({ attackerModel: e.target.value })}
                style={{ ...textareaStyle, minHeight: 90 }}
              />
            </Field>
          </div>
          <Hint>
            {form.source === 'new'
              ? 'Stored in every scan as configuration.deployment and in the assessment deployment context. The attacker model guides validation and ranking.'
              : 'Stored in the assessment deployment context. The attacker model guides validation and ranking.'}
          </Hint>

          {label('MODEL')}
          <div style={{ marginBottom: 24 }}>
            <ModelConfiguration
              value={form}
              onChange={(value) =>
                set({
                  model: value.model,
                  model_provider: value.model_provider,
                  harness: value.harness,
                  thinking_effort: value.thinking_effort,
                })
              }
              providers={refData.modelProviders}
              catalog={refData.modelCatalog}
              catalogError={catalogError}
            />
            <CodexAccessProgramSelect
              value={codexAccessProgram}
              selectable={selectablePrograms}
              onChange={(program) => set({ codex_access_program: program })}
            />
            <Hint>
              {form.source === 'new'
                ? 'Used by every scan and by the assessment. Accounts of the provider are managed on the Accounts page.'
                : 'Used by the assessment stages.'}
            </Hint>
          </div>

          {form.source === 'new' && (
            <>
              <WorkflowChecklist
                workflows={workflows}
                selectedIds={form.workflowIds || []}
                onToggle={toggleWorkflow}
                onSelectAll={() => set({ workflowIds: portfolioIds })}
                onClear={() => set({ workflowIds: [] })}
                heading={(extra) => label('PORTFOLIO', extra)}
              />

              {label('SCAN SETTINGS')}
              <label style={{ display: 'flex', gap: 9, alignItems: 'center', fontSize: 13.5, marginBottom: 10 }}>
                <input
                  type="checkbox"
                  checked={form.neutralPreset}
                  onChange={(e) => set({ neutralPreset: e.target.checked })}
                />
                Neutral internal-assessment preset
              </label>
              {form.neutralPreset ? (
                <div
                  style={{
                    border: '1px solid var(--border)',
                    borderRadius: 10,
                    padding: '10px 14px',
                    marginBottom: 12,
                    background: 'var(--surface-2)',
                  }}
                >
                  {preset.settings.map(([key, value]) => (
                    <div key={key} style={{ display: 'flex', gap: 10, fontSize: 12.5, padding: '3px 0' }}>
                      <span className="mono" style={{ color: 'var(--text-3)', minWidth: 130 }}>
                        {key}
                      </span>
                      <span>{value}</span>
                    </div>
                  ))}
                  {!preset.ready && (
                    <FieldError>The preset needs the seeded neutral ranker and the Triage note post-script.</FieldError>
                  )}
                </div>
              ) : (
                <div
                  className="create-scan-two-column"
                  style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 12 }}
                >
                  <Field label="post-script">
                    <select
                      aria-label="Post-script"
                      value={form.postScriptId}
                      onChange={(e) => set({ postScriptId: e.target.value })}
                      style={selectStyle}
                    >
                      <option value="">Select a post-script</option>
                      {refData.postScripts.map((item) => (
                        <option key={item.id} value={item.id}>
                          {item.name}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field label="severity ranker">
                    <select
                      aria-label="Severity ranker"
                      value={form.rankerId}
                      onChange={(e) => set({ rankerId: e.target.value })}
                      style={selectStyle}
                    >
                      <option value="">Select a ranker</option>
                      {refData.severityRankers.map((item) => (
                        <option key={item.id} value={item.id}>
                          {item.name}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>
              )}
              <div style={{ maxWidth: 280, marginBottom: 12 }}>
                <Field label="maximum model jobs per scan">
                  <Input
                    aria-label="Maximum model jobs per scan"
                    value={form.scanJobLimit}
                    onChange={(e) => set({ scanJobLimit: e.target.value })}
                    placeholder="unlimited"
                    mono
                  />
                  {!isPositiveIntegerText(form.scanJobLimit) && (
                    <FieldError>Enter a whole number from 1 to 1,000,000.</FieldError>
                  )}
                </Field>
              </div>
              {expectedExtra.map((key) => (
                <div key={key} style={{ marginBottom: 12 }}>
                  <Field label={`extra.${key}`}>
                    <textarea
                      value={form.extra[key] || ''}
                      onChange={(e) => set({ extra: { ...form.extra, [key]: e.target.value } })}
                      style={textareaStyle}
                    />
                  </Field>
                </div>
              ))}
              <Hint>
                Scans are queued together; the engine&apos;s concurrency settings decide how many run at once. When a
                scan reaches its job limit it lists the units it did not analyse and still finishes.
              </Hint>
            </>
          )}

          {label('ASSESSMENT')}
          <div
            className="create-scan-two-column"
            style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 12 }}
          >
            <Field label="severity ranker">
              <select
                aria-label="Assessment severity ranker"
                value={form.assessmentRankerId}
                onChange={(e) => set({ assessmentRankerId: e.target.value })}
                style={selectStyle}
              >
                <option value="">Default neutral ranker</option>
                {refData.severityRankers
                  .filter((item) => item.mode === 'neutral')
                  .map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.name}
                    </option>
                  ))}
              </select>
            </Field>
            <Field label="maximum assessment model jobs">
              <Input
                aria-label="Maximum assessment model jobs"
                value={form.assessmentJobLimit}
                onChange={(e) => set({ assessmentJobLimit: e.target.value })}
                mono
              />
              {!isPositiveIntegerText(form.assessmentJobLimit, 5000) && (
                <FieldError>Enter a whole number from 1 to 5,000.</FieldError>
              )}
            </Field>
          </div>
          {form.source === 'existing' && (
            <label style={{ display: 'flex', gap: 9, alignItems: 'center', fontSize: 13, marginBottom: 12 }}>
              <input
                type="checkbox"
                checked={form.importToolsFirst}
                onChange={(e) => set({ importToolsFirst: e.target.checked })}
              />
              Import deterministic tool results before starting (the assessment waits until you start it)
            </label>
          )}
          <Hint>
            {form.source === 'new'
              ? 'Deterministic tool results (SARIF, CycloneDX, gitleaks, …) can be imported on the assessment page while the scans run.'
              : 'Deterministic tool results can be imported on the assessment page before it starts collecting.'}
          </Hint>
        </div>
      </div>

      <div
        className="create-scan-footer"
        style={{
          borderTop: '1px solid var(--border)',
          padding: '14px 32px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
          flexWrap: 'wrap',
          background: 'var(--surface)',
        }}
      >
        <div style={{ fontSize: 12.5, color: serverErrors.length ? 'var(--fail)' : 'var(--text-2)', minWidth: 0 }}>
          {serverErrors.length ? (
            <ul role="alert" style={{ margin: 0, paddingLeft: 16 }}>
              {serverErrors.map((message) => (
                <li key={message}>{message}</li>
              ))}
            </ul>
          ) : (
            `${
              form.source === 'new'
                ? `${selectedWorkflows.length} scan${selectedWorkflows.length === 1 ? '' : 's'} on ${
                    form.repoKind === 'remote'
                      ? (pinnedCommit(form) || '').slice(0, 12) || 'an unresolved revision'
                      : 'a folder snapshot'
                  }`
                : `${form.existingScanIds.length} scan${form.existingScanIds.length === 1 ? '' : 's'} selected`
            }${selectablePrograms.length ? ` · access program: ${codexAccessProgramLabel(codexAccessProgram)}` : ''}`
          )}
        </div>
        <div style={{ display: 'flex', gap: 9 }}>
          <Button variant="ghost" to="/assessments">
            Cancel
          </Button>
          <Button disabled={Boolean(blocker) || saving} onClick={submit}>
            {saving
              ? 'Creating…'
              : blocker || (form.source === 'new' ? 'Start scans and assessment' : 'Create assessment')}
          </Button>
        </div>
      </div>
    </div>
  );
}

function Hint({ children }) {
  return <div style={{ fontSize: 11.5, lineHeight: 1.5, color: 'var(--text-3)', margin: '0 0 24px' }}>{children}</div>;
}

function LinkButton({ children, onClick }) {
  return (
    <button
      type="button"
      onClick={onClick}
      style={{ border: 0, background: 'none', padding: 0, color: 'var(--accent)', cursor: 'pointer', font: 'inherit' }}
    >
      {children}
    </button>
  );
}

function WorkflowRow({ workflow, checked, onToggle }) {
  return (
    <label
      style={{
        display: 'flex',
        gap: 10,
        alignItems: 'flex-start',
        padding: '9px 12px',
        borderBottom: '1px solid var(--border-2)',
        cursor: 'pointer',
      }}
    >
      <input type="checkbox" checked={checked} onChange={() => onToggle(workflow.id)} style={{ marginTop: 3 }} />
      <span style={{ minWidth: 0 }}>
        <span className="mono" style={{ fontWeight: 600, fontSize: 13, overflowWrap: 'anywhere' }}>
          {workflow.name}
        </span>
        {!isPortfolioWorkflow(workflow) && (
          <span style={{ fontSize: 11, color: 'var(--text-3)' }}> · not part of the portfolio</span>
        )}
        {workflow.description && (
          <span style={{ display: 'block', fontSize: 12, color: 'var(--text-2)', marginTop: 2 }}>
            {workflow.description}
          </span>
        )}
      </span>
    </label>
  );
}

/**
 * Workflow checklist. Only the newest copy of each portfolio workflow is listed and preselected; older copies
 * (same name with a " (<label>)" suffix) sit behind a collapsed disclosure and warn when ticked next to the newer one.
 */
export function WorkflowChecklist({ workflows, selectedIds, onToggle, onSelectAll, onClear, heading }) {
  const { current, olderByName } = splitWorkflowVersions(workflows);
  const older = current.flatMap((workflow) => olderByName.get(baseWorkflowName(workflow.name)) || []);
  const ordered = orderedWorkflows(current);
  const selected = new Set(selectedIds.map(String));
  const olderSelected = older.filter((workflow) => selected.has(String(workflow.id))).length;
  const duplicates = duplicateVersionNames(workflows, selectedIds);
  const defaultCount = portfolioWorkflowIds(workflows).length;
  const summary = `${ordered.filter((workflow) => selected.has(String(workflow.id))).length} of ${ordered.length} selected${
    olderSelected ? ` (+${olderSelected} older)` : ''
  }`;
  const rowFor = (workflow) => (
    <WorkflowRow
      key={workflow.id}
      workflow={workflow}
      checked={selected.has(String(workflow.id))}
      onToggle={onToggle}
    />
  );
  return (
    <>
      {heading(summary)}
      <div style={{ display: 'flex', gap: 14, marginBottom: 8, fontSize: 12.5 }}>
        <LinkButton onClick={onSelectAll}>Select all assessment workflows ({defaultCount})</LinkButton>
        <LinkButton onClick={onClear}>Clear</LinkButton>
      </div>
      <div
        role="group"
        aria-label="Workflows"
        style={{
          border: '1px solid var(--border)',
          borderRadius: 10,
          marginBottom: duplicates.length ? 12 : 24,
          maxHeight: 360,
          overflowY: 'auto',
        }}
      >
        {ordered.map(rowFor)}
        {older.length > 0 && (
          <details>
            <summary
              style={{
                padding: '9px 12px',
                cursor: 'pointer',
                fontSize: 12.5,
                color: 'var(--accent)',
                userSelect: 'none',
              }}
            >
              Show older versions ({older.length})
            </summary>
            {orderedWorkflows(older).map(rowFor)}
          </details>
        )}
      </div>
      {duplicates.length > 0 && (
        <div
          role="alert"
          style={{
            border: '1px solid var(--border)',
            borderRadius: 8,
            padding: '8px 12px',
            marginBottom: 24,
            fontSize: 12.5,
            lineHeight: 1.5,
            color: 'var(--text-2)',
          }}
        >
          Both an older and a newer version of the same workflow are selected, which runs duplicate scans:{' '}
          <span className="mono">{duplicates.join(', ')}</span>. Untick one version unless this is intended.
        </div>
      )}
    </>
  );
}

export function ExistingScans({ groups, selected, selectedGroup, onToggle }) {
  if (!groups.length) {
    return (
      <div
        style={{
          fontSize: 12.5,
          color: 'var(--text-3)',
          border: '1px dashed var(--border)',
          borderRadius: 8,
          padding: '12px 14px',
          marginBottom: 24,
        }}
      >
        No completed scans yet. Use <strong>Run new scans</strong> to scan a repository and assess it in one step.
      </div>
    );
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 24 }}>
      {groups.map((group) => (
        <div key={group.key} style={{ border: '1px solid var(--border)', borderRadius: 10, overflow: 'hidden' }}>
          <div
            className="mono"
            style={{ fontSize: 12, padding: '8px 12px', background: 'var(--surface-2)', overflowWrap: 'anywhere' }}
          >
            {group.repoDisplay || group.repoFull} @ {String(group.commitSha || '').slice(0, 12)}
          </div>
          {group.scans.map((scan) => {
            const problem = scanSelectionProblem(scan);
            const otherGroup = selectedGroup && selectedGroup !== group.key;
            const disabled = Boolean(problem) || otherGroup;
            return (
              <label
                key={scan.id}
                title={problem || (otherGroup ? 'Scans must target the same repository and commit.' : undefined)}
                style={{
                  display: 'flex',
                  gap: 10,
                  alignItems: 'center',
                  padding: '8px 12px',
                  borderTop: '1px solid var(--border-2)',
                  fontSize: 13,
                  opacity: disabled ? 0.55 : 1,
                  cursor: disabled ? 'default' : 'pointer',
                  flexWrap: 'wrap',
                }}
              >
                <input
                  type="checkbox"
                  disabled={disabled}
                  checked={selected.includes(String(scan.id))}
                  onChange={() => onToggle(scan)}
                />
                <Link to={`/scans/${scan.id}`} className="mono" style={{ color: 'var(--text-2)' }}>
                  #{scan.id}
                </Link>
                <span className="mono" style={{ fontWeight: 600 }}>
                  {scan.workflowName || 'workflow'}
                </span>
                <StatusBadge status={scan.status} size="sm" />
                {problem && <span style={{ fontSize: 11.5, color: 'var(--text-3)' }}>{problem}</span>}
              </label>
            );
          })}
        </div>
      ))}
    </div>
  );
}
