import { describe, expect, it } from 'vitest';
import {
  assessmentControls,
  assessmentPhase,
  buildExistingPayload,
  buildLaunchPayload,
  canRelaunch,
  confirmationFor,
  groupScansByRevision,
  neutralPreset,
  baseWorkflowName,
  duplicateVersionNames,
  orderedWorkflows,
  portfolioWorkflowIds,
  relaunchPlan,
  splitWorkflowVersions,
  scanSelectionProblem,
} from './assessmentLaunch.js';
import { initialAssessmentForm } from '../pages/NewAssessment.jsx';

const SHA = 'a'.repeat(40);
const WORKFLOWS = [
  { id: 1, name: 'external-flow-analysis' },
  { id: 2, name: 'Cosmos ABCI' },
  { id: 3, name: 'security-coverage-authn' },
];
const REFS = {
  severityRankers: [
    { id: 4, name: 'Neutral', mode: 'neutral', content: 'rules v1' },
    { id: 5, name: 'Neutral v2', mode: 'neutral', scoring: 'cvss4_evidence', content: 'rules v2' },
    { id: 6, name: 'Bounty', mode: 'bounty', content: 'bounty' },
  ],
  postScripts: [{ id: 7, name: 'Triage note' }],
};

describe('assessment launch helpers', () => {
  it('preselects the portfolio and prefers the evidence-based neutral ranker', () => {
    expect(portfolioWorkflowIds(WORKFLOWS)).toEqual(['1', '3']);
    const preset = neutralPreset(REFS);
    expect(preset.ready).toBe(true);
    expect(preset.ranker.id).toBe(5);
    expect(preset.settings.map(([key]) => key)).toContain('job_limit_action');
  });

  it('builds a launch body pinned to the resolved commit, with an Azure DevOps URL in canonical form', () => {
    const form = {
      ...initialAssessmentForm(),
      name: ' Orders ',
      repoUrl: 'https://contoso.visualstudio.com/Orders/_git/api',
      refKind: 'branch',
      ref: 'main',
      revision: { status: 'resolved', commit: SHA, ref: 'main', kind: 'branch' },
      workflowIds: ['1', '3'],
      deployment: {
        exposure: 'internet',
        authentication: '',
        data_sensitivity: '',
        hosting: '',
        trust_boundaries: '',
        notes: ' n ',
      },
      model: 'm',
      model_provider: 'openrouter',
    };
    const body = buildLaunchPayload(form, REFS, null);
    expect(body.name).toBe('Orders');
    expect(body.repository).toEqual({
      kind: 'remote',
      repository: 'https://dev.azure.com/contoso/Orders/_git/api',
      ref: 'main',
      refKind: 'branch',
      commit: SHA,
    });
    expect(body.deployment).toEqual({ exposure: 'internet', notes: 'n' });
    expect(body.scan).toMatchObject({
      postScriptIds: ['7'],
      severityRankerMode: 'neutral',
      jobLimit: 400,
      repeatRuns: 1,
    });
    expect(body.scan.severityRanker).toContain('rules v2');
  });

  it('builds an existing-scans body that waits when tool results are imported first', () => {
    const form = {
      ...initialAssessmentForm('existing'),
      name: 'x',
      existingScanIds: ['4', '5'],
      importToolsFirst: true,
    };
    expect(buildExistingPayload(form, null)).toMatchObject({ scanIds: ['4', '5'], autoStart: false });
  });

  it('groups completed scans by repository and commit and flags unpinned ones', () => {
    const scans = [
      { id: 1, status: 'completed', repoFull: 'o/r', commitSha: SHA },
      { id: 2, status: 'completed', repoFull: 'o/r', commitSha: 'HEAD' },
      { id: 3, status: 'completed', repoFull: 'o/r', commitSha: SHA },
    ];
    const groups = groupScansByRevision(scans);
    expect(groups.map((group) => group.scans.length)).toEqual([2, 1]);
    expect(scanSelectionProblem(scans[1])).toMatch(/unpinned/);
    expect(scanSelectionProblem(scans[0])).toBeNull();
  });

  it('derives phase and controls from the stored state, so they survive a reload', () => {
    const launch = { revision: { kind: 'remote', commit: SHA } };
    const waiting = { status: 'waiting_for_scans', configuration: { launch }, counts: { jobs: [] } };
    expect(assessmentPhase(waiting)).toBe('scanning');
    expect(assessmentControls(waiting)).toMatchObject({
      canPause: true,
      canResume: false,
      canCancel: true,
      canImportTools: true,
    });
    const paused = { ...waiting, status: 'stopped', error: 'Paused by the operator.' };
    expect(assessmentPhase(paused)).toBe('scanning');
    expect(assessmentControls(paused)).toMatchObject({ canResume: true, resumeLabel: 'Resume', canCancel: true });
    const cancelled = { ...paused, error: 'Cancelled by the operator.' };
    expect(assessmentControls(cancelled).canCancel).toBe(false);
    const running = { status: 'running', configuration: {}, counts: { jobs: [{ status: 'completed' }] } };
    expect(assessmentPhase(running)).toBe('assessing');
    expect(assessmentControls(running).canImportTools).toBe(false);
    expect(assessmentPhase({ status: 'completed' })).toBe('done');
    // Old API-created assessments (no launch record) stay readable.
    expect(assessmentControls({ status: 'completed', configuration: {} })).toMatchObject({
      canPause: false,
      canResume: false,
      canCancel: false,
    });
  });

  it('explains what each confirmed action does', () => {
    expect(confirmationFor('proceed_without', {}, { id: '9', workflowName: 'w' }).body).toMatch(/not analysed/);
    expect(confirmationFor('cancel', {}).danger).toBe(true);
  });
});

describe('workflow versions', () => {
  const wf = (id, name) => ({ id: String(id), name });
  const names = (list) => list.map((w) => w.name);

  it('strips only a trailing label suffix', () => {
    expect(baseWorkflowName('security-coverage-authn-authz (pilot-1)')).toBe('security-coverage-authn-authz');
    expect(baseWorkflowName('security-coverage-authn-authz')).toBe('security-coverage-authn-authz');
    expect(baseWorkflowName('a (x) b')).toBe('a (x) b');
  });

  it('preselects only the newest of two copies', () => {
    const list = [wf(3, 'security-coverage-x'), wf(30, 'security-coverage-x (v2)')];
    expect(portfolioWorkflowIds(list)).toEqual(['30']);
    const { current, olderByName } = splitWorkflowVersions(list);
    expect(names(current)).toEqual(['security-coverage-x (v2)']);
    expect(names(olderByName.get('security-coverage-x'))).toEqual(['security-coverage-x']);
  });

  it('keeps the newest of three copies by numeric id, whatever the order or labels', () => {
    const list = [wf(9, 'security-coverage-x (b)'), wf(100, 'security-coverage-x (c)'), wf(20, 'security-coverage-x')];
    expect(portfolioWorkflowIds(list)).toEqual(['100']);
    expect(names(splitWorkflowVersions(list).olderByName.get('security-coverage-x'))).toEqual([
      'security-coverage-x',
      'security-coverage-x (b)',
    ]);
  });

  it('leaves single copies alone and includes a labelled external-flow-analysis in its group', () => {
    const list = [wf(1, 'external-flow-analysis'), wf(2, 'security-coverage-a'), wf(3, 'security-coverage-b')];
    expect(portfolioWorkflowIds(list)).toEqual(['1', '2', '3']);
    expect(splitWorkflowVersions(list).olderByName.size).toBe(0);
    expect(portfolioWorkflowIds([wf(1, 'external-flow-analysis'), wf(5, 'external-flow-analysis (r2)')])).toEqual([
      '5',
    ]);
  });

  it('handles an empty list and never groups or preselects non-portfolio workflows', () => {
    expect(portfolioWorkflowIds([])).toEqual([]);
    expect(portfolioWorkflowIds(undefined)).toEqual([]);
    const list = [wf(1, 'Custom review'), wf(2, 'Custom review (copy)'), wf(3, 'Cosmos ABCI')];
    const { current, olderByName } = splitWorkflowVersions(list);
    expect(names(current)).toEqual(['Custom review', 'Custom review (copy)', 'Cosmos ABCI']);
    expect(olderByName.size).toBe(0);
    expect(portfolioWorkflowIds(list)).toEqual([]);
    expect(names(orderedWorkflows(list))[0]).toBe('Cosmos ABCI');
  });

  it('selects 10 of 19 on the pilot-style deployment', () => {
    const list = [wf(1, 'external-flow-analysis')];
    for (let i = 0; i < 9; i += 1) {
      list.push(wf(10 + i, `security-coverage-area-${i}`), wf(100 + i, `security-coverage-area-${i} (pilot-1)`));
    }
    expect(list).toHaveLength(19);
    const ids = portfolioWorkflowIds(list);
    expect(ids).toHaveLength(10);
    expect(ids).toContain('1');
    expect(ids.filter((id) => Number(id) >= 100)).toHaveLength(9);
  });

  it('warns only when two versions of the same workflow are ticked', () => {
    const list = [wf(3, 'security-coverage-x'), wf(30, 'security-coverage-x (v2)'), wf(4, 'security-coverage-y')];
    expect(duplicateVersionNames(list, ['30', '4'])).toEqual([]);
    expect(duplicateVersionNames(list, ['3'])).toEqual([]);
    expect(duplicateVersionNames(list, ['3', '30'])).toEqual(['security-coverage-x']);
  });
});

describe('relaunch', () => {
  const launched = (overrides = {}) => ({
    id: '7',
    name: 'Orders',
    status: 'stopped',
    model: 'gpt-x',
    configuration: {
      codexAccessProgram: null,
      launch: {
        revision: { kind: 'remote', ref: 'main', refKind: 'branch', commit: SHA },
        workflows: [{ workflowId: '1' }, { workflowId: '3' }],
      },
    },
    ...overrides,
  });

  it('is offered only for launched assessments that are no longer running', () => {
    for (const status of ['stopped', 'failed', 'completed', 'needs_decision']) {
      expect(canRelaunch(launched({ status }))).toBe(true);
    }
    for (const status of ['waiting_for_scans', 'pending', 'running']) {
      expect(canRelaunch(launched({ status }))).toBe(false);
    }
    expect(canRelaunch(launched({ configuration: { launch: null } }))).toBe(false);
  });

  it('summarises the relaunch and defaults the access program to Daybreak Blue when offered', () => {
    expect(relaunchPlan(launched(), ['daybreak_blue'])).toEqual({
      name: 'Orders (relaunch)',
      revision: 'main',
      shortCommit: SHA.slice(0, 12),
      workflowCount: 2,
      model: 'gpt-x',
      codexAccessProgram: 'daybreak_blue',
    });
    expect(relaunchPlan(launched(), []).codexAccessProgram).toBe('');
    const red = launched();
    red.configuration.codexAccessProgram = 'daybreak_red';
    expect(relaunchPlan(red, ['daybreak_blue', 'daybreak_red']).codexAccessProgram).toBe('daybreak_red');
  });
});
