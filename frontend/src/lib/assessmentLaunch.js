// Pure helpers for the "New assessment" flow and the assessment controls.
import { combineSeverityRanker } from './severityRanker.js';
import { normalizeRemoteRepo } from './repositoryInput.js';

export const PORTFOLIO_WORKFLOW = 'external-flow-analysis';
export const PORTFOLIO_PREFIX = 'security-coverage-';
export const NEUTRAL_POST_SCRIPT = 'Triage note';
export const DEFAULT_SCAN_JOB_LIMIT = '400';
export const DEFAULT_ASSESSMENT_JOB_LIMIT = '300';
// The engine's documented default (assessments/validation.py DEFAULT_ATTACKER_MODEL).
export const DEFAULT_ATTACKER_MODEL =
  'Assume an unauthenticated remote attacker who can reach every network interface the application exposes, and ' +
  'authenticated users holding the lowest privileges the application grants to self-service or ordinary accounts. ' +
  'Operators and administrators who deploy and configure the application, and the build and runtime environment, ' +
  'are trusted unless the deployment context says otherwise.';

export const DEPLOYMENT_FIELDS = [
  ['exposure', 'Exposure'],
  ['authentication', 'Authentication mechanism'],
  ['data_sensitivity', 'Data sensitivity'],
  ['hosting', 'Hosting'],
  ['trust_boundaries', 'Trust boundaries'],
  ['notes', 'Notes'],
];
export const EXPOSURE_OPTIONS = [
  ['', 'Not specified'],
  ['internet', 'Internet-facing'],
  ['internal', 'Internal network only'],
  ['mixed', 'Mixed (public and internal interfaces)'],
];
export const EMPTY_DEPLOYMENT = Object.freeze(Object.fromEntries(DEPLOYMENT_FIELDS.map(([key]) => [key, ''])));
export const TOOL_FORMATS = [
  'sarif',
  'cyclonedx',
  'osv-scanner',
  'gitleaks',
  'trivy',
  'npm-audit',
  'semgrep',
  'dotnet-vulnerable',
  'checkov',
];

const FULL_COMMIT_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;

export function isPortfolioWorkflow(workflow) {
  const name = workflow?.name || '';
  return name === PORTFOLIO_WORKFLOW || name.startsWith(PORTFOLIO_PREFIX);
}

/** Workflow ids of the assessment portfolio: external-flow-analysis and every security-coverage workflow. */
export function portfolioWorkflowIds(workflows) {
  return (workflows || []).filter(isPortfolioWorkflow).map((workflow) => String(workflow.id));
}

/** Portfolio workflows first (external-flow-analysis, then coverage by name), then the rest by name. */
export function orderedWorkflows(workflows) {
  const rank = (workflow) => (workflow.name === PORTFOLIO_WORKFLOW ? 0 : isPortfolioWorkflow(workflow) ? 1 : 2);
  return [...(workflows || [])].sort(
    (left, right) => rank(left) - rank(right) || String(left.name).localeCompare(String(right.name))
  );
}

/** The neutral internal-assessment preset: neutral ranker (evidence-based when installed) and the Triage note. */
export function neutralPreset({ severityRankers = [], postScripts = [] } = {}) {
  const neutral = severityRankers.filter((ranker) => ranker.mode === 'neutral');
  const ranker = neutral.find((item) => item.scoring === 'cvss4_evidence') || neutral[0] || null;
  const postScript = postScripts.find((item) => item.name === NEUTRAL_POST_SCRIPT) || null;
  return {
    ranker,
    postScript,
    ready: Boolean(ranker && postScript),
    settings: [
      ['Severity ranker', ranker ? `${ranker.name} (neutral mode)` : 'no neutral ranker installed'],
      ['Post-script', postScript ? postScript.name : `"${NEUTRAL_POST_SCRIPT}" is not installed`],
      ['Agent skills', 'none'],
      ['repeat_runs', '1'],
      ['job_limit_action', 'complete (the scan lists the units it did not analyse and still finishes)'],
    ],
  };
}

export function deploymentFacts(deployment) {
  return Object.fromEntries(
    DEPLOYMENT_FIELDS.map(([key]) => [key, (deployment?.[key] || '').trim()]).filter(([, value]) => value)
  );
}

export function deploymentContextText(deployment) {
  const facts = deploymentFacts(deployment);
  return DEPLOYMENT_FIELDS.filter(([key]) => facts[key])
    .map(([key, label]) => `${label}: ${facts[key]}`)
    .join('\n');
}

function optionalInteger(text) {
  const value = `${text ?? ''}`.trim();
  return value ? Number(value) : null;
}

export function isPositiveIntegerText(text, max = 1_000_000) {
  const value = `${text ?? ''}`.trim();
  return !value || (/^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= max);
}

function modelFields(form, codexAccessProgram) {
  return {
    model: form.model,
    model_provider: form.model_provider,
    harness: form.harness,
    thinking_effort: form.thinking_effort,
    codex_access_program: codexAccessProgram || null,
  };
}

/** Scan-level settings: the neutral preset or the operator's own post-script and ranker. */
export function scanSettings(form, { severityRankers = [], postScripts = [] } = {}) {
  const preset = neutralPreset({ severityRankers, postScripts });
  if (form.neutralPreset) {
    return {
      postScriptIds: preset.postScript ? [String(preset.postScript.id)] : [],
      severityRanker: combineSeverityRanker([preset.ranker?.content || ''], ''),
      severityRankerMode: 'neutral',
      preset: { name: 'neutral-internal-assessment', rankerId: preset.ranker ? String(preset.ranker.id) : null },
    };
  }
  const ranker = severityRankers.find((item) => String(item.id) === String(form.rankerId));
  return {
    postScriptIds: form.postScriptId ? [String(form.postScriptId)] : [],
    severityRanker: combineSeverityRanker([ranker?.content || ''], ''),
    severityRankerMode: ranker?.mode || undefined,
    preset: null,
  };
}

/** POST /api/assessments/launch body. */
export function buildLaunchPayload(form, refs, codexAccessProgram) {
  const settings = scanSettings(form, refs);
  const remote = form.repoKind === 'remote';
  return {
    name: form.name.trim(),
    asvsLevel: Number(form.asvsLevel),
    ...modelFields(form, codexAccessProgram),
    severityRankerId: form.assessmentRankerId || null,
    jobLimit: optionalInteger(form.assessmentJobLimit),
    attackerModel: form.attackerModel,
    deployment: deploymentFacts(form.deployment),
    repository: remote
      ? {
          kind: 'remote',
          repository: normalizeRemoteRepo(form.repoUrl.trim()),
          ref: form.revision?.ref || form.ref,
          refKind: form.revision?.kind || form.refKind,
          commit: form.revision?.status === 'resolved' ? form.revision.commit : null,
        }
      : { kind: 'local', repository: form.repoLocal },
    workflowIds: form.workflowIds,
    scan: {
      postScriptIds: settings.postScriptIds,
      agentSkillIds: [],
      severityRanker: settings.severityRanker,
      ...(settings.severityRankerMode ? { severityRankerMode: settings.severityRankerMode } : {}),
      repeatRuns: 1,
      jobLimitAction: 'complete',
      jobLimit: optionalInteger(form.scanJobLimit),
      extra: form.extra || {},
      preset: settings.preset,
    },
  };
}

/** POST /api/assessments body for completed scans already in the system. */
export function buildExistingPayload(form, codexAccessProgram) {
  return {
    name: form.name.trim(),
    scanIds: form.existingScanIds,
    asvsLevel: Number(form.asvsLevel),
    ...modelFields(form, codexAccessProgram),
    severityRankerId: form.assessmentRankerId || null,
    jobLimit: optionalInteger(form.assessmentJobLimit),
    attackerModel: form.attackerModel,
    deploymentContext: deploymentContextText(form.deployment),
    // Tool output can only be imported before the assessment starts collecting.
    autoStart: !form.importToolsFirst,
  };
}

/** Why completed scans cannot be combined, or null. Mirrors the backend member-scan rules. */
export function scanSelectionProblem(scan) {
  if (scan.status !== 'completed') return 'not completed';
  if (scan.repoKind !== 'local' && !FULL_COMMIT_RE.test(scan.commitSha || '')) {
    return `unpinned revision ${scan.commitSha || ''}`.trim();
  }
  return null;
}

export function scanGroupKey(scan) {
  return `${scan.repoFull}\u0000${scan.commitSha}`;
}

/** Group completed scans by repository and commit, newest group first. */
export function groupScansByRevision(scans) {
  const groups = new Map();
  for (const scan of scans || []) {
    const key = scanGroupKey(scan);
    if (!groups.has(key)) {
      groups.set(key, {
        key,
        repoFull: scan.repoFull,
        repoDisplay: scan.repoDisplay,
        commitSha: scan.commitSha,
        scans: [],
      });
    }
    groups.get(key).scans.push(scan);
  }
  return [...groups.values()];
}

/** Which part of its life an assessment is in: scanning, assessing or done. */
export function assessmentPhase(assessment) {
  const status = assessment?.status;
  const jobs = assessment?.counts?.jobs || [];
  const launched = Boolean(assessment?.configuration?.launch);
  if (status === 'completed') return 'done';
  if (status === 'waiting_for_scans' || status === 'needs_decision') return 'scanning';
  if (status === 'stopped' && launched && jobs.length === 0) return 'scanning';
  return 'assessing';
}

export function isCancelled(assessment) {
  return assessment?.status === 'stopped' && assessment?.error === 'Cancelled by the operator.';
}

/** Buttons the assessment page offers in the current state. */
export function assessmentControls(assessment) {
  const status = assessment?.status;
  const jobs = assessment?.counts?.jobs || [];
  const launched = Boolean(assessment?.configuration?.launch);
  const notStarted = status === 'stopped' && jobs.length === 0 && !launched && !assessment?.error;
  return {
    canPause: ['waiting_for_scans', 'needs_decision', 'pending', 'running'].includes(status),
    canResume: ['stopped', 'failed'].includes(status),
    resumeLabel: notStarted ? 'Start assessment' : status === 'failed' ? 'Retry' : 'Resume',
    canCancel:
      ['waiting_for_scans', 'needs_decision', 'pending', 'running'].includes(status) ||
      (status === 'stopped' && !isCancelled(assessment) && !notStarted),
    canImportTools: ['pending', 'stopped', 'waiting_for_scans', 'needs_decision'].includes(status) && jobs.length === 0,
  };
}

/** Confirmation text for a control. */
export function confirmationFor(action, assessment, scan = null) {
  const scanning = assessmentPhase(assessment) === 'scanning';
  switch (action) {
    case 'pause':
      return scanning
        ? {
            title: 'Pause the assessment?',
            body: 'Running member scans pause (completed work is kept) and queued scans are stopped so they do not start. Resume restarts them.',
            confirm: 'Pause',
          }
        : {
            title: 'Pause the assessment?',
            body: 'No new assessment job starts; a job already running finishes. Resume continues from the last completed job.',
            confirm: 'Pause',
          };
    case 'resume':
      return {
        title: 'Resume the assessment?',
        body: scanning
          ? 'Paused and stopped member scans are queued again. The assessment starts once every member scan has completed.'
          : 'The assessment continues from the last completed job; failed jobs of the current stage run again.',
        confirm: 'Resume',
      };
    case 'cancel':
      return {
        title: 'Cancel the assessment?',
        body: 'Every member scan that has not finished is stopped and the assessment is stopped. Completed work is kept; you can resume or delete it later.',
        confirm: 'Cancel assessment',
        danger: true,
      };
    case 'retry_scan':
      return {
        title: `Retry scan #${scan?.id}?`,
        body: `${scan?.workflowName || 'The scan'} is queued again; completed units are kept. The assessment starts when every member scan has completed.`,
        confirm: 'Retry scan',
      };
    case 'proceed_without':
      return {
        title: `Proceed without scan #${scan?.id}?`,
        body: `${scan?.workflowName || 'This workflow'} is left out. The report lists it as not analysed and makes no overall assurance statement.`,
        confirm: 'Proceed without it',
        danger: true,
      };
    default:
      return { title: 'Confirm', body: '', confirm: 'Confirm' };
  }
}
