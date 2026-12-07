import assert from 'node:assert/strict';
import test from 'node:test';

import {
  deploymentContextText,
  isPortfolioWorkflowName,
  launchView,
  memberScanBody,
  memberView,
  planLaunchAction,
  relaunchAccessProgram,
  relaunchBody,
  relaunchName,
  validateDeploymentFacts,
  validateLaunchAction,
  validateLaunchRequest,
} from '../src/lib/assessmentLaunch.js';
import { checkMemberScans, serializeAssessment } from '../src/lib/assessments.js';
import { ValidationError } from '../src/lib/validation.js';
import {
  applyLaunchAction,
  changeAssessmentStatus,
  insertLaunch,
  prepareLaunch,
  prepareRelaunch,
} from '../src/routes/assessments.js';

const SHA = '1'.repeat(40);
const MODEL = { model: 'example/model', model_provider: 'openrouter', harness: 'codex', thinking_effort: 'medium' };

function launchBody(overrides = {}) {
  return {
    name: 'Orders service',
    asvsLevel: 2,
    ...MODEL,
    repository: { kind: 'remote', repository: 'https://github.com/org/orders', ref: 'main', refKind: 'branch' },
    workflowIds: ['3', '4', '5'],
    deployment: { exposure: 'internet', authentication: 'OIDC', notes: '' },
    attackerModel: 'Remote unauthenticated attacker.',
    scan: {
      postScriptIds: ['12'],
      agentSkillIds: [],
      severityRanker: 'neutral rules',
      severityRankerMode: 'neutral',
      repeatRuns: 1,
      jobLimitAction: 'complete',
      jobLimit: 400,
      preset: { name: 'neutral-internal-assessment' },
    },
    ...overrides,
  };
}

// prepareScanCreate double: records the body and returns what insertScan would need.
function fakePrepare(bodies) {
  return async (body) => {
    bodies.push(body);
    return { valid: { commitSha: body.commit_sha ?? 'LOCAL_SNAPSHOT', repoFull: 'org/orders' }, body };
  };
}

test('validateLaunchRequest normalizes the repository, workflows, deployment facts and scan settings', () => {
  const launch = validateLaunchRequest(launchBody());
  assert.deepEqual(launch.repository, {
    kind: 'remote',
    repository: 'https://github.com/org/orders',
    ref: 'main',
    refKind: 'branch',
    commit: null,
  });
  assert.deepEqual(launch.workflowIds, ['3', '4', '5']);
  assert.deepEqual(launch.deployment, { exposure: 'internet', authentication: 'OIDC' });
  assert.equal(launch.deploymentText, 'Exposure: internet\nAuthentication mechanism: OIDC');
  assert.equal(launch.scan.repeatRuns, 1);
  assert.equal(launch.scan.jobLimitAction, 'complete');
  assert.throws(
    () => validateLaunchRequest(launchBody({ workflowIds: [], deployment: { exposure: 'cloud' }, scan: {} })),
    (error) => {
      assert.ok(error instanceof ValidationError);
      const fields = error.errors.map((item) => item.field);
      for (const field of ['workflowIds', 'deployment.exposure', 'scan.severityRanker'])
        assert.ok(fields.includes(field));
      return true;
    }
  );
  assert.throws(
    () => validateLaunchRequest(launchBody({ repository: { repository: 'org/a', commit: 'abc123' } })),
    (error) => error.errors.some((item) => item.field === 'repository.commit')
  );
  assert.deepEqual(validateDeploymentFacts(null), { facts: {}, contextText: '' });
  assert.equal(deploymentContextText({}), '');
  assert.ok(isPortfolioWorkflowName('external-flow-analysis'));
  assert.ok(isPortfolioWorkflowName('security-coverage-cryptography'));
  assert.ok(!isPortfolioWorkflowName('Cosmos ABCI Panic Halt Review'));
});

test('prepareLaunch resolves the revision once and pins every member scan to that commit', async () => {
  const resolved = [];
  const bodies = [];
  const result = await prepareLaunch(launchBody(), {
    resolveRef: async (repository, ref, options) => {
      resolved.push([repository, ref, options.kind]);
      return { commit: SHA, ref, kind: 'branch' };
    },
    prepareScan: fakePrepare(bodies),
  });
  assert.deepEqual(resolved, [['https://github.com/org/orders', 'main', 'branch']]);
  assert.equal(result.commit, SHA);
  assert.equal(bodies.length, 3);
  for (const body of bodies) {
    assert.equal(body.commit_sha, SHA, 'never HEAD or a branch name');
    assert.equal(body.repo_full, 'https://github.com/org/orders');
    assert.deepEqual(body.configuration.deployment, { exposure: 'internet', authentication: 'OIDC' });
    assert.equal(body.configuration.repeat_runs, 1);
    assert.equal(body.configuration.job_limit_action, 'complete');
    assert.deepEqual(body.agentSkillIds, []);
    assert.equal(body.severity_ranker_mode, 'neutral');
    assert.equal(body.jobLimit, 400);
  }
  assert.deepEqual(
    bodies.map((body) => body.workflowId),
    ['3', '4', '5']
  );
  assert.match(result.input.configuration.deployment_context, /^Exposure: internet/);
  assert.equal(result.input.configuration.attacker_model, 'Remote unauthenticated attacker.');
});

test('prepareLaunch uses the commit the operator saw and reports resolution failures as validation errors', async () => {
  const pinned = launchBody({ repository: { repository: 'org/orders', ref: 'main', commit: SHA.toUpperCase() } });
  const bodies = [];
  const result = await prepareLaunch(pinned, {
    resolveRef: async () => assert.fail('a pinned commit is not resolved again'),
    prepareScan: fakePrepare(bodies),
  });
  assert.equal(result.commit, SHA);
  assert.ok(bodies.every((body) => body.commit_sha === SHA));

  const { RepositoryRefError } = await import('../src/lib/repositoryRefs.js');
  await assert.rejects(
    prepareLaunch(launchBody(), {
      resolveRef: async () => {
        throw new RepositoryRefError('ref_not_found', 'No branch or tag named "main" was found.');
      },
      prepareScan: fakePrepare([]),
    }),
    (error) => error instanceof ValidationError && error.errors[0].field === 'repository.ref'
  );

  const local = await prepareLaunch(launchBody({ repository: { kind: 'local', repository: 'orders-service' } }), {
    resolveRef: async () => assert.fail('local folders are snapshotted'),
    prepareScan: fakePrepare([]),
  });
  assert.equal(local.commit, null);
});

function launchTx({ workflows, created = [] } = {}) {
  return {
    workflow: {
      findMany: async () => workflows ?? [3n, 4n, 5n].map((id) => ({ id, name: `security-coverage-${id}` })),
    },
    severityRanker: { findUnique: async () => ({ id: 1n }) },
    modelCatalog: { findUnique: async () => null },
    securityAssessment: {
      create: async ({ data }) => {
        created.push(data);
        return { id: 77n, ...data };
      },
    },
  };
}

test('insertLaunch records every member scan as one waiting group with the pinned revision', async () => {
  const prepared = await prepareLaunch(launchBody(), {
    resolveRef: async () => ({ commit: SHA, ref: 'main', kind: 'branch' }),
    prepareScan: fakePrepare([]),
  });
  const created = [];
  let nextId = 100n;
  const inserted = [];
  const row = await insertLaunch(launchTx({ created }), prepared, {
    assertAvailable: async () => {},
    insert: async (tx, item, status) => {
      inserted.push(status);
      nextId += 1n;
      return { id: nextId, status, repoFull: 'org/orders', commitSha: item.body.commit_sha, configuration: {} };
    },
  });
  assert.deepEqual(inserted, ['pending', 'pending', 'pending']);
  assert.equal(row.status, 'waiting_for_scans');
  assert.equal(row.commitSha, SHA);
  assert.deepEqual(row.scanIds, [101n, 102n, 103n]);
  const launch = row.configuration.launch;
  assert.equal(launch.version, 1);
  assert.deepEqual(launch.revision, {
    kind: 'remote',
    repository: 'https://github.com/org/orders',
    ref: 'main',
    ref_kind: 'branch',
    commit: SHA,
  });
  assert.deepEqual(
    launch.workflows.map((item) => [item.scan_id, item.workflow_name]),
    [
      ['101', 'security-coverage-3'],
      ['102', 'security-coverage-4'],
      ['103', 'security-coverage-5'],
    ]
  );
  const view = serializeAssessment(row);
  assert.equal(view.configuration.launch.revision.commit, SHA);
  assert.equal(view.configuration.launch.workflows[0].workflowName, 'security-coverage-3');

  await assert.rejects(
    insertLaunch(launchTx({ workflows: [{ id: 3n, name: 'a' }] }), prepared, {
      assertAvailable: async () => {},
      insert: async () => assert.fail('nothing is inserted for a missing workflow'),
    }),
    (error) => error instanceof ValidationError && error.errors[0].field === 'workflowIds'
  );
});

test('new assessments reject unresolved revisions; local snapshots without a declared commit stay accepted', () => {
  const scan = (id, commitSha, status = 'completed') => ({ id: BigInt(id), status, repoFull: 'org/a', commitSha });
  assert.throws(
    () => checkMemberScans([1n, 2n], [scan(1, 'HEAD'), scan(2, 'HEAD')]),
    (error) => /unresolved revision "HEAD"/.test(error.errors[0].message)
  );
  assert.throws(() => checkMemberScans([1n], [scan(1, 'main')]), ValidationError);
  assert.throws(
    () => checkMemberScans([1n, 2n], [scan(1, SHA), scan(2, 'HEAD')]),
    (error) => /same repository and commit/i.test(error.errors[0].message)
  );
  assert.deepEqual(checkMemberScans([1n], [scan(1, SHA)]), { repoFull: 'org/a', commitSha: SHA });
  assert.deepEqual(checkMemberScans([1n], [scan(1, 'LOCAL_SNAPSHOT')]), {
    repoFull: 'org/a',
    commitSha: 'LOCAL_SNAPSHOT',
  });
  // The launch flow checks the same revision rules before the scans have run.
  assert.deepEqual(checkMemberScans([1n], [scan(1, SHA, 'pending')], { requireCompleted: false }).commitSha, SHA);
  assert.throws(
    () => checkMemberScans([1n], [scan(1, SHA, 'pending')]),
    (error) => /Only completed scans/.test(error.errors[0].message)
  );
});

const LAUNCH = {
  version: 1,
  workflows: [
    { scan_id: '1', workflow_name: 'external-flow-analysis' },
    { scan_id: '2', workflow_name: 'security-coverage-cryptography' },
    { scan_id: '3', workflow_name: 'security-coverage-dependencies' },
  ],
  excluded: [],
};

function launched(status, extra = {}) {
  return { id: 9n, status, scanIds: [1n, 2n, 3n], configuration: { job_limit: 300, launch: LAUNCH }, ...extra };
}

test('pausing a scanning group pauses running scans and stops queued ones; resume restarts them', () => {
  const scans = [
    { id: 1n, status: 'running' },
    { id: 2n, status: 'queued' },
    { id: 3n, status: 'completed' },
  ];
  const pause = planLaunchAction({ assessment: launched('waiting_for_scans'), scans, jobCount: 0, action: 'pause' });
  assert.equal(pause.assessment.status, 'stopped');
  assert.deepEqual(pause.scans, [
    { id: 1n, status: 'paused' },
    { id: 2n, status: 'stopped' },
  ]);
  const paused = [
    { id: 1n, status: 'paused' },
    { id: 2n, status: 'stopped' },
    { id: 3n, status: 'completed' },
  ];
  const resume = planLaunchAction({ assessment: launched('stopped'), scans: paused, jobCount: 0, action: 'resume' });
  assert.deepEqual(resume.assessment, { status: 'waiting_for_scans', error: null });
  assert.deepEqual(resume.scans, [
    { id: 1n, status: 'pending' },
    { id: 2n, status: 'pending' },
  ]);
  // Once collecting has started, pause and resume are the assessment's own stop and resume.
  assert.deepEqual(planLaunchAction({ assessment: launched('running'), scans, jobCount: 4, action: 'pause' }), {
    kind: 'delegate',
    status: 'stopped',
  });
  assert.deepEqual(planLaunchAction({ assessment: launched('stopped'), scans, jobCount: 4, action: 'resume' }), {
    kind: 'delegate',
    status: 'pending',
  });
  const cancel = planLaunchAction({ assessment: launched('waiting_for_scans'), scans, jobCount: 0, action: 'cancel' });
  assert.deepEqual(cancel.assessment, { status: 'stopped', error: 'Cancelled by the operator.' });
  assert.deepEqual(
    cancel.scans.map((item) => item.status),
    ['stopped', 'stopped']
  );
  assert.equal(
    planLaunchAction({ assessment: launched('completed'), scans, jobCount: 9, action: 'cancel' }).kind,
    'conflict'
  );
});

test('a failed member scan needs a decision: retry it or proceed without it', () => {
  const scans = [
    { id: 1n, status: 'completed' },
    { id: 2n, status: 'failed' },
    { id: 3n, status: 'completed' },
  ];
  const assessment = launched('needs_decision');
  const retry = planLaunchAction({ assessment, scans, jobCount: 0, action: 'retry_scan', scanId: '2' });
  assert.deepEqual(retry.scans, [{ id: 2n, status: 'pending' }]);
  assert.equal(retry.assessment.status, 'waiting_for_scans');
  assert.equal(
    planLaunchAction({ assessment, scans, jobCount: 0, action: 'retry_scan', scanId: '1' }).kind,
    'conflict',
    'a completed scan is not retried'
  );
  const proceed = planLaunchAction({ assessment, scans, jobCount: 0, action: 'proceed_without', scanId: '2' });
  assert.deepEqual(proceed.assessment.scanIds, [1n, 3n]);
  assert.equal(proceed.assessment.status, 'waiting_for_scans');
  assert.deepEqual(proceed.assessment.configuration.launch.excluded, [
    { scan_id: '2', workflow: 'security-coverage-cryptography', scan_status: 'failed' },
  ]);
  assert.equal(proceed.assessment.configuration.job_limit, 300, 'the rest of the configuration is kept');
  assert.deepEqual(launchView(proceed.assessment.configuration).excluded, [
    { scanId: '2', workflowName: 'security-coverage-cryptography', scanStatus: 'failed' },
  ]);
  assert.equal(
    planLaunchAction({
      assessment: launched('waiting_for_scans'),
      scans,
      jobCount: 0,
      action: 'retry_scan',
      scanId: '2',
    }).kind,
    'conflict'
  );
  const single = { ...assessment, scanIds: [2n] };
  assert.match(
    planLaunchAction({ assessment: single, scans: [scans[1]], jobCount: 0, action: 'proceed_without', scanId: '2' })
      .error,
    /at least one member scan/
  );
});

test('assessments without a launch record keep their behaviour', () => {
  const old = { id: 2n, status: 'stopped', scanIds: [1n], configuration: { job_limit: 300 } };
  assert.equal(launchView(old.configuration), null);
  assert.equal(serializeAssessment(old).configuration.launch, null);
  assert.deepEqual(planLaunchAction({ assessment: old, scans: [], jobCount: 0, action: 'resume' }), {
    kind: 'delegate',
    status: 'pending',
  });
  assert.equal(
    planLaunchAction({
      assessment: { ...old, status: 'needs_decision' },
      scans: [],
      jobCount: 0,
      action: 'retry_scan',
      scanId: '1',
    }).kind,
    'conflict'
  );
  assert.throws(() => validateLaunchAction({ action: 'explode' }), ValidationError);
  assert.throws(() => validateLaunchAction({ action: 'retry_scan' }), ValidationError);
  assert.deepEqual(validateLaunchAction({ action: 'pause' }), { action: 'pause', scanId: null });
});

function actionTx(assessment, { scans = [], jobCount = 0 } = {}) {
  const updates = [];
  return {
    updates,
    $queryRaw: async () => [],
    scan: { findMany: async () => scans },
    assessmentJob: { count: async () => jobCount, updateMany: async () => ({ count: 0 }) },
    securityAssessment: {
      findUnique: async () => assessment,
      update: async ({ data }) => {
        updates.push(data);
        return { ...assessment, ...data };
      },
    },
  };
}

test('applyLaunchAction changes member scans through the scan status rules and the assessment in one transaction', async () => {
  const scans = [
    { id: 1n, status: 'running' },
    { id: 2n, status: 'pending' },
    { id: 3n, status: 'completed' },
  ];
  const tx = actionTx(launched('waiting_for_scans'), { scans });
  const patched = [];
  const result = await applyLaunchAction(
    tx,
    9n,
    { action: 'pause' },
    {
      patchScan: async (innerTx, id, body) => patched.push([id, body.status]),
    }
  );
  assert.equal(result.kind, 'ok');
  assert.deepEqual(patched, [
    [1n, 'paused'],
    [2n, 'stopped'],
  ]);
  assert.equal(tx.updates[0].status, 'stopped');

  const missing = actionTx(null);
  assert.equal((await applyLaunchAction(missing, 9n, { action: 'pause' })).kind, 'not-found');
});

test('resuming a stopped launch through PATCH waits for the scans instead of collecting early', async () => {
  const waiting = actionTx(launched('stopped'), { jobCount: 0 });
  const result = await changeAssessmentStatus(waiting, 9n, 'pending');
  assert.equal(result.assessment.status, 'waiting_for_scans');
  const collecting = actionTx(launched('stopped'), { jobCount: 3 });
  assert.equal((await changeAssessmentStatus(collecting, 9n, 'pending')).assessment.status, 'pending');
  const old = actionTx({ id: 2n, status: 'stopped', scanIds: [1n], configuration: {} });
  assert.equal((await changeAssessmentStatus(old, 2n, 'pending')).assessment.status, 'pending');
});

test('member scan summaries carry progress only, never account or provider details', () => {
  const view = memberView({
    id: '7',
    status: 'running',
    workflowId: '3',
    workflowName: 'external-flow-analysis',
    commitSha: SHA,
    progress: '40%',
    progressLabel: '4 / 10 workflow lineages',
    statusSummary: { activeJobCount: 2, latestError: { message: 'account work-login rate limited' } },
    jobsStarted: 4,
    jobLimit: 400,
    incomplete_units: [{}],
    analysis_complete: false,
    accountLabel: 'work-login',
    codexAccountId: 'acct-1',
    reasoning: { account: 'work-login' },
  });
  assert.deepEqual(Object.keys(view).sort(), [
    'activeJobCount',
    'analysisComplete',
    'commitSha',
    'excluded',
    'id',
    'incompleteUnitCount',
    'jobLimit',
    'jobsStarted',
    'progress',
    'progressLabel',
    'status',
    'workflowId',
    'workflowName',
  ]);
  assert.ok(!JSON.stringify(view).includes('work-login'));
  assert.equal(memberView({ id: 1n }).incompleteUnitCount, null);
});

test('memberScanBody sends local folders without a commit', () => {
  const launch = validateLaunchRequest(launchBody({ repository: { kind: 'local', repository: 'orders' } }));
  const body = memberScanBody({ launch, workflowId: '3', commit: null, body: MODEL });
  assert.equal(body.repo_kind, 'local');
  assert.equal('commit_sha' in body, false);
});

test('prepareLaunch refuses an Azure DevOps repository outside the allowlist and passes its pinned commit on', async () => {
  const ado = 'https://dev.azure.com/contoso/Orders/_git/api';
  await assert.rejects(
    prepareLaunch(launchBody({ repository: { repository: ado, ref: 'main', refKind: 'branch' } }), {
      resolveRef: async () => {
        const error = new Error('This repository is not on the Azure DevOps allowlist.');
        error.code = 'azure_devops_repository_not_allowed';
        error.status = 403;
        throw error;
      },
      prepareScan: async () => assert.fail('no scan is prepared for a refused repository'),
    }),
    (error) =>
      error instanceof ValidationError &&
      error.errors[0].field === 'repository.ref' &&
      /allowlist/.test(error.errors[0].message)
  );
  const bodies = [];
  const result = await prepareLaunch(launchBody({ repository: { repository: ado, ref: 'main', refKind: 'branch' } }), {
    resolveRef: async (repository, ref, { kind }) => {
      assert.deepEqual([repository, ref, kind], [ado, 'main', 'branch']);
      return { commit: SHA, ref: 'main', kind: 'branch' };
    },
    prepareScan: fakePrepare(bodies),
  });
  assert.equal(result.commit, SHA);
  // Every member scan body carries the Azure DevOps URL and the pinned commit; prepareScanCreate then
  // pins (and allowlist-checks) it again through pinAzureDevOpsRevisions like any new scan.
  assert.ok(bodies.every((body) => body.repo_full === ado && body.commit_sha === SHA));
});

// A stored launched assessment row (as insertLaunch writes it) and a fake db for prepareRelaunch.
function launchedRow(overrides = {}) {
  return {
    id: 7n,
    name: 'Orders service',
    status: 'stopped',
    asvsLevel: 2,
    scanIds: [101n, 102n],
    model: 'gpt-x',
    modelProvider: 'codex',
    harness: 'codex',
    thinkingEffort: 'high',
    configuration: {
      stages: { dedupe: true, validation: false, ranking: true, requirements: true },
      job_limit: 250,
      severity_ranker_id: '9',
      deployment_context: 'Exposure: internet\nAuthentication mechanism: OIDC\n\nRuns behind a WAF.',
      attacker_model: 'Remote unauthenticated attacker.',
      launch: {
        version: 1,
        revision: {
          kind: 'remote',
          repository: 'https://github.com/org/orders',
          ref: 'main',
          ref_kind: 'branch',
          commit: SHA,
        },
        workflows: [
          { scan_id: '101', workflow_id: '3', workflow_name: 'a' },
          { scan_id: '102', workflow_id: '4', workflow_name: 'b' },
        ],
        excluded: [],
        deployment: { exposure: 'internet', authentication: 'OIDC' },
        scan_settings: {
          post_script_ids: ['12'],
          agent_skill_ids: [],
          repeat_runs: 1,
          job_limit_action: 'stop',
          job_limit: 400,
          preset: { name: 'neutral-internal-assessment' },
        },
      },
    },
    ...overrides,
  };
}

function relaunchDb({ row = launchedRow(), scan = undefined, accessPrograms = ['daybreak_blue'] } = {}) {
  return {
    securityAssessment: { findUnique: async () => row },
    scan: {
      findFirst: async () =>
        scan === undefined
          ? {
              severityRanker: 'neutral rules',
              severityRankerMode: 'neutral',
              repoScope: 'full repository',
              extra: { k: 'v' },
            }
          : scan,
    },
    modelCatalog: {
      findUnique: async () => ({
        provider: 'codex',
        defaultModel: 'gpt-x',
        models: [{ id: 'gpt-x', accessPrograms }],
      }),
    },
  };
}

async function relaunch(body, options = {}) {
  const bodies = [];
  const resolve = async () => assert.fail('a relaunch reuses the stored commit');
  const result = await prepareRelaunch(7n, body, {
    db: relaunchDb(options),
    prepare: (launchBody) => prepareLaunch(launchBody, { resolveRef: resolve, prepareScan: fakePrepare(bodies) }),
  });
  return { result, bodies };
}

test('prepareRelaunch repeats the stored launch on the same commit through prepareLaunch', async () => {
  const { result, bodies } = await relaunch({});
  assert.equal(result.kind, 'ok');
  const { input, launch, commit } = result.prepared;
  assert.equal(commit, SHA);
  assert.equal(input.name, 'Orders service (relaunch)');
  assert.equal(input.asvsLevel, 2);
  assert.deepEqual(input.selection, {
    model: 'gpt-x',
    modelProvider: 'codex',
    harness: 'codex',
    thinkingEffort: 'high',
  });
  assert.equal(input.configuration.job_limit, 250);
  assert.equal(input.configuration.severity_ranker_id, '9');
  assert.equal(input.configuration.attacker_model, 'Remote unauthenticated attacker.');
  assert.equal(input.configuration.stages.validation, false);
  // The structured facts are not prepended twice.
  assert.equal(
    input.configuration.deployment_context,
    'Exposure: internet\nAuthentication mechanism: OIDC\n\nRuns behind a WAF.'
  );
  assert.deepEqual(launch.workflowIds, ['3', '4']);
  assert.equal(launch.scan.jobLimitAction, 'stop');
  assert.deepEqual(launch.scan.preset, { name: 'neutral-internal-assessment' });
  assert.equal(bodies.length, 2);
  for (const body of bodies) {
    assert.equal(body.commit_sha, SHA);
    assert.equal(body.severity_ranker, 'neutral rules');
    assert.equal(body.severity_ranker_mode, 'neutral');
    assert.deepEqual(body.extra, { k: 'v' });
    assert.equal(body.jobLimit, 400);
    assert.equal(body.codex_access_program, 'daybreak_blue');
  }

  const named = await relaunch({ name: 'Second pass' });
  assert.equal(named.result.prepared.input.name, 'Second pass');
});

test('relaunch access program: requested, else stored, else Daybreak Blue when the catalog offers it', async () => {
  const program = async (body, options) => (await relaunch(body, options)).result.prepared.input.codexAccessProgram;
  assert.equal(await program({}), 'daybreak_blue');
  assert.equal(await program({}, { accessPrograms: [] }), null);
  assert.equal(await program({ codex_access_program: '' }), null, 'an explicit standard choice is kept');
  const row = launchedRow();
  row.configuration.codex_access_program = 'daybreak_red';
  assert.equal(await program({}, { row, accessPrograms: ['daybreak_blue', 'daybreak_red'] }), 'daybreak_red');
  // Validated against the current catalog exactly like a launch (insertLaunch's reference checks).
  const red = await relaunch({ codex_access_program: 'daybreak_red' });
  const tx = { ...launchTx(), modelCatalog: relaunchDb().modelCatalog };
  await assert.rejects(
    insertLaunch(tx, red.result.prepared, {
      assertAvailable: async () => {},
      insert: async () => assert.fail('nothing is inserted for an unavailable program'),
    }),
    (error) => error instanceof ValidationError && error.errors[0].field === 'codex_access_program'
  );
  const other = launchedRow({ modelProvider: 'openrouter', harness: 'codex', model: 'example/model' });
  assert.equal(await program({}, { row: other }), null);
  assert.equal(relaunchAccessProgram({ body: {}, stored: null, offered: ['daybreak_blue'] }), 'daybreak_blue');
});

test('prepareRelaunch: unknown ids, assessments without a launch and deleted member scans', async () => {
  const none = await prepareRelaunch(8n, {}, { db: { securityAssessment: { findUnique: async () => null } } });
  assert.equal(none.kind, 'not-found');
  const existing = await prepareRelaunch(
    5n,
    {},
    {
      db: relaunchDb({ row: launchedRow({ configuration: { stages: {}, job_limit: 300 } }) }),
      prepare: async () => assert.fail('nothing is prepared'),
    }
  );
  assert.equal(existing.kind, 'conflict');
  assert.match(existing.error, /no stored launch/);
  const deleted = await prepareRelaunch(
    7n,
    {},
    {
      db: relaunchDb({ scan: null }),
      prepare: async () => assert.fail('nothing is prepared'),
    }
  );
  assert.equal(deleted.kind, 'conflict');
  assert.equal(relaunchName('x'.repeat(200)).length, 200);
  assert.ok(relaunchName('x'.repeat(200)).endsWith(' (relaunch)'));
  const local = relaunchBody({
    assessment: launchedRow({
      configuration: {
        launch: { ...launchedRow().configuration.launch, revision: { kind: 'local', repository: 'orders' } },
      },
    }),
    scan: null,
  });
  assert.deepEqual(local.repository, { kind: 'local', repository: 'orders' });
});
