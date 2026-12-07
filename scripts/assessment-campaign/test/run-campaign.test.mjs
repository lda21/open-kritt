import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { EXIT, campaignStatus, runCampaign, stopCampaign } from '../lib/campaign.mjs';
import { loadCampaign, normalizeCampaign } from '../lib/config.mjs';
import { createLogger, createRedactor } from '../lib/log.mjs';
import { ACCOUNT_EMAIL, ACCOUNT_LABEL, WORKFLOW_NAMES, createFakeApi } from './fake-api.mjs';

const RUNNER = fileURLToPath(new URL('../run-campaign.mjs', import.meta.url));
const EXAMPLE = fileURLToPath(new URL('../campaign.example.json', import.meta.url));
const FOLDER = 'svc@0123456789ab';
const COMMIT = '0123456789abcdef0123456789abcdef01234567';
const roots = [];

function sha256(text) {
  return createHash('sha256').update(text).digest('hex');
}

function fixture({ workflows = WORKFLOW_NAMES.slice(0, 3), tools = true, overrides = {} } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'campaign-test-'));
  roots.push(root);
  const repos = path.join(root, 'local_repos');
  const snapshot = path.join(repos, FOLDER);
  fs.mkdirSync(path.join(snapshot, 'src'), { recursive: true });
  for (const name of ['a.txt', 'b.txt', 'src/c.txt']) fs.writeFileSync(path.join(snapshot, name), `${name}\n`);
  fs.writeFileSync(
    path.join(repos, `${FOLDER}.snapshot.json`),
    JSON.stringify({
      snapshot: FOLDER,
      commit: COMMIT,
      tree: 'f'.repeat(40),
      origin: 'https://git.example.com/org/svc',
      file_count: 3,
      archive_sha256: 'a'.repeat(64),
      created_at: '2026-12-01T00:00:00.000Z',
      warnings: [],
      source_revision: { commit: COMMIT, tree: 'f'.repeat(40), origin: 'https://git.example.com/org/svc' },
    })
  );
  const toolDir = path.join(root, 'tool-output');
  fs.mkdirSync(toolDir);
  const audit = JSON.stringify({ auditReportVersion: 2, vulnerabilities: {} });
  fs.writeFileSync(path.join(toolDir, 'npm-audit.json'), audit);
  fs.writeFileSync(
    path.join(toolDir, 'manifest.json'),
    JSON.stringify({
      manifest_version: 1,
      target_name: FOLDER,
      tools: [
        {
          tool: 'npm',
          version: '10.8.2',
          format: 'npm-audit',
          category: 'sca',
          file: 'npm-audit.json',
          status: 'ok',
          sha256: sha256(audit),
        },
        { tool: 'gitleaks', status: 'not_installed', file: null },
      ],
    })
  );
  const campaign = {
    campaignVersion: 1,
    name: 'test campaign',
    api: { baseUrl: 'http://127.0.0.1:1' },
    outputDir: './out',
    snapshot: {
      folder: FOLDER,
      manifest: `./local_repos/${FOLDER}.snapshot.json`,
      localPath: `./local_repos/${FOLDER}`,
    },
    workflows,
    model: { provider: 'codex', harness: 'codex', model: 'test-model', thinkingEffort: 'high', account: ACCOUNT_LABEL },
    scans: { jobLimit: 50, maxConcurrent: 2 },
    context: {
      deployment: { environment: 'production', tls: 'at the load balancer' },
      attackerModel: 'internet users',
    },
    assessment: { name: 'svc assessment', asvsLevel: 2 },
    ...(tools ? { tools: { outputDir: './tool-output' } } : {}),
    requiredSettings: { disableScanWebTools: true, cyberSafetyRetryCount: 0 },
    limits: { maxRateLimitWaitSeconds: 60 },
    polling: { initialSeconds: 0.002, maxSeconds: 0.01 },
    ...overrides,
  };
  const file = path.join(root, 'campaign.json');
  return { root, file, campaign, write: (baseUrl) => writeCampaign(file, campaign, baseUrl) };
}

function writeCampaign(file, campaign, baseUrl) {
  fs.writeFileSync(file, JSON.stringify({ ...campaign, api: { ...campaign.api, baseUrl } }, null, 2));
  return loadCampaign(file);
}

class TestCrash extends Error {
  constructor(at) {
    super(`test crash at ${at}`);
    this.name = 'TestCrash';
  }
}

async function run(loaded, extra = {}) {
  const lines = [];
  const code = await runCampaign({
    campaign: loaded.campaign,
    campaignFile: loaded.file,
    campaignFileSha256: loaded.fileSha256,
    stdout: (line) => lines.push(line),
    retryDelayMs: 1,
    ...extra,
  });
  return { code, lines };
}

function readState(root) {
  return JSON.parse(fs.readFileSync(path.join(root, 'out', 'campaign-state.json'), 'utf8'));
}

function readSummary(root) {
  return JSON.parse(fs.readFileSync(path.join(root, 'out', 'campaign-summary.json'), 'utf8'));
}

let api;
let baseUrl;

before(async () => {
  api = createFakeApi();
  baseUrl = await api.start();
});

after(async () => {
  await api.close();
  for (const root of roots) fs.rmSync(root, { recursive: true, force: true });
});

async function withApi(options, body) {
  const fake = createFakeApi(options);
  const url = await fake.start();
  try {
    return await body(fake, url);
  } finally {
    await fake.close();
  }
}

test('the example campaign file is valid', () => {
  const raw = JSON.parse(fs.readFileSync(EXAMPLE, 'utf8'));
  const campaign = normalizeCampaign(raw, { baseDir: path.dirname(EXAMPLE) });
  assert.equal(campaign.workflows.length, 10);
  assert.equal(campaign.scans.maxConcurrent, 2);
});

test('the campaign file is validated with every problem listed', () => {
  assert.throws(
    () => normalizeCampaign({ campaignVersion: 1, workflows: [], api: { token: 'x' }, model: {}, surprise: 1 }),
    (error) =>
      error.problems.some((problem) => problem.includes('api.token is not allowed')) &&
      error.problems.some((problem) => problem.includes('Unknown top-level key "surprise"')) &&
      error.problems.some((problem) => problem.includes('workflows must be a non-empty array'))
  );
});

test('happy path: scans, tool import, assessment and exports', async () => {
  await withApi({}, async (fake, url) => {
    const fx = fixture();
    const loaded = fx.write(url);
    const { code, lines } = await run(loaded);
    assert.equal(code, EXIT.complete, lines.join('\n'));
    const scans = [...fake.world.scans.values()];
    assert.equal(scans.length, 3);
    for (const scan of scans) {
      assert.equal(scan.body.repo_full, FOLDER);
      assert.deepEqual(scan.body.agentSkillIds, []);
      assert.equal(scan.body.severity_ranker_mode, 'neutral');
      assert.equal(scan.body.postScriptId, '7');
      assert.equal(scan.body.configuration.repeat_runs, 1);
      assert.equal(scan.body.configuration.job_limit_action, 'complete');
      assert.equal(scan.body.configuration.source_revision.commit, COMMIT);
      assert.equal(scan.body.configuration.source_revision.archive_sha256, 'a'.repeat(64));
      assert.equal(scan.body.configuration.deployment.environment, 'production');
      assert.equal(scan.body.jobLimit, 50);
    }
    assert.equal(fake.world.assessments.size, 1);
    const assessment = [...fake.world.assessments.values()][0];
    assert.deepEqual(assessment.body.scanIds.map(Number).sort(), scans.map((scan) => scan.id).sort());
    assert.equal(assessment.body.autoStart, false);
    assert.equal(assessment.body.attackerModel, 'internet users');
    assert.match(assessment.body.deploymentContext, /tls: at the load balancer/);
    assert.equal(assessment.toolRuns.length, 1);

    const summary = readSummary(fx.root);
    assert.equal(summary.outcome.exitCode, 0);
    assert.equal(summary.revision.commit, COMMIT);
    assert.equal(summary.totals.scansCompleted, 3);
    assert.equal(summary.assessment.rateLimitDeferrals, 1);
    assert.equal(summary.scans[0].tokenUsage.total_tokens, 120);
    assert.equal(summary.assessment.tokenUsage.total_tokens, 55);
    assert.deepEqual(summary.notAnalysed.toolsNotRun, [{ tool: 'gitleaks', status: 'not_installed' }]);
    for (const file of summary.exports.files) {
      const content = fs.readFileSync(path.join(fx.root, 'out', 'exports', file.file));
      assert.equal(sha256(content), file.sha256, file.file);
    }
    const sums = fs.readFileSync(path.join(fx.root, 'out', 'SHA256SUMS'), 'utf8');
    assert.match(sums, /campaign-summary\.json/);
    assert.match(fs.readFileSync(path.join(fx.root, 'out', 'campaign-summary.md'), 'utf8'), /## Not analysed/);
    const events = fs
      .readFileSync(path.join(fx.root, 'out', 'campaign-events.jsonl'), 'utf8')
      .trim()
      .split('\n');
    assert.ok(events.every((line) => JSON.parse(line).event));

    // A second run changes nothing.
    const before = fake.mutations().length;
    const again = await run(loaded);
    assert.equal(again.code, EXIT.complete);
    assert.equal(fake.mutations().length, before);
  });
});

const CRASH_POINTS = [
  { kind: 'checkpoint', at: 'scan-creating' },
  { kind: 'afterCreate', at: 'scan' },
  { kind: 'checkpoint', at: 'phase-1-done' },
  { kind: 'checkpoint', at: 'monitor-tick' },
  { kind: 'checkpoint', at: 'phase-2-done' },
  { kind: 'afterCreate', at: 'assessment' },
  { kind: 'checkpoint', at: 'assessment-created' },
  { kind: 'checkpoint', at: 'tools-imported' },
  { kind: 'checkpoint', at: 'assessment-started' },
  { kind: 'checkpoint', at: 'assessment-tick' },
  { kind: 'checkpoint', at: 'exported' },
];

for (const point of CRASH_POINTS) {
  test(`resume after a crash at ${point.kind} ${point.at} creates no duplicates`, async () => {
    await withApi({}, async (fake, url) => {
      const fx = fixture();
      const loaded = fx.write(url);
      let crashed = false;
      const hooks = {
        onCheckpoint(name) {
          if (point.kind === 'checkpoint' && name === point.at && !crashed) {
            crashed = true;
            throw new TestCrash(name);
          }
        },
        afterCreate(kind) {
          if (point.kind === 'afterCreate' && kind === point.at && !crashed) {
            crashed = true;
            throw new TestCrash(kind);
          }
        },
      };
      await assert.rejects(run(loaded, { hooks }), { name: 'TestCrash' });
      assert.ok(crashed);
      assert.ok(!fs.existsSync(path.join(fx.root, 'out', 'campaign-state.lock')), 'lock released');
      const { code, lines } = await run(loaded);
      assert.equal(code, EXIT.complete, lines.join('\n'));
      assert.equal(fake.world.scans.size, 3, 'one scan per planned unit');
      assert.equal(fake.world.assessments.size, 1, 'one assessment');
      assert.equal([...fake.world.assessments.values()][0].toolRuns.length, 1, 'one tool run');
      assert.equal(readState(fx.root).phases.export.status, 'done');
    });
  });
}

test('a lost scan-create response is recovered from the campaign marker', async () => {
  await withApi({ failPostOnce: 'scan' }, async (fake, url) => {
    const fx = fixture();
    const { code, lines } = await run(fx.write(url));
    assert.equal(code, EXIT.complete, lines.join('\n'));
    assert.equal(fake.world.scans.size, 3);
  });
});

test('a missing workflow fails preflight and creates nothing', async () => {
  await withApi(
    { workflows: WORKFLOW_NAMES.filter((name) => name !== 'security-coverage-cryptography') },
    async (fake, url) => {
      const fx = fixture({ workflows: WORKFLOW_NAMES });
      const { code, lines } = await run(fx.write(url));
      assert.equal(code, EXIT.error);
      assert.match(lines.join('\n'), /Workflow "security-coverage-cryptography" is not installed/);
      assert.equal(fake.mutations().length, 0);
    }
  );
});

test('a setting that differs from the campaign refuses to start without changing it', async () => {
  await withApi(
    { settings: { disableScanWebTools: { value: false }, cyberSafetyRetryCount: { value: 0 } } },
    async (fake, url) => {
      const fx = fixture();
      const { code, lines } = await run(fx.write(url));
      assert.equal(code, EXIT.error);
      assert.match(lines.join('\n'), /disableScanWebTools is false but the campaign requires true/);
      assert.equal(fake.mutations().length, 0);
    }
  );
});

test('a changed snapshot folder is refused', async () => {
  await withApi({ fileCount: 4 }, async (fake, url) => {
    const fx = fixture();
    const { code, lines } = await run(fx.write(url));
    assert.equal(code, EXIT.error);
    assert.match(lines.join('\n'), /changed after it was exported/);
    assert.equal(fake.mutations().length, 0);
  });
});

test('a policy-blocked scan is recorded, never retried, and the others continue', async () => {
  const blocked = {
    status: 'failed',
    reasoning: { error: 'Provider refused. Diagnostic: cyber_safety_blocked' },
    latestError: { message: 'blocked', knownError: { key: 'openai_cyber_access_blocked' } },
  };
  await withApi({ scripts: { 'security-coverage-authn-authz': ['running', blocked] } }, async (fake, url) => {
    const fx = fixture({ overrides: { limits: { resumeTransientFailures: true, maxResumesPerScan: 3 } } });
    const { code, lines } = await run(fx.write(url));
    assert.equal(code, EXIT.stoppedOnPolicyBlock, lines.join('\n'));
    const blockedScan = [...fake.world.scans.values()].find(
      (scan) => scan.workflowName === 'security-coverage-authn-authz'
    );
    assert.equal(blockedScan.patches, undefined, 'the blocked scan was never patched');
    assert.equal(fake.world.scans.size, 3, 'never resubmitted');
    const assessment = [...fake.world.assessments.values()][0];
    assert.equal(assessment.body.scanIds.length, 2);
    assert.ok(!assessment.body.scanIds.includes(String(blockedScan.id)));
    const summary = readSummary(fx.root);
    assert.equal(summary.notAnalysed.excludedScans[0].outcome, 'policy_blocked');
    // Re-running does not resubmit or resume it either.
    const again = await run(fx.write(url));
    assert.equal(again.code, EXIT.stoppedOnPolicyBlock);
    assert.equal(fake.world.scans.size, 3);
    assert.equal(blockedScan.patches, undefined);
  });
});

test('onPolicyBlock "stop" halts the campaign and a re-run continues without the blocked scan', async () => {
  const blocked = { status: 'failed', reasoning: { error: 'Diagnostic: cyber_safety_blocked' } };
  await withApi({ scripts: { 'external-flow-analysis': ['running', blocked] } }, async (fake, url) => {
    const fx = fixture({ overrides: { limits: { onPolicyBlock: 'stop' } } });
    const first = await run(fx.write(url));
    assert.equal(first.code, EXIT.stoppedOnPolicyBlock);
    assert.equal(fake.world.assessments.size, 0);
    const second = await run(fx.write(url));
    assert.equal(second.code, EXIT.stoppedOnPolicyBlock, second.lines.join('\n'));
    assert.equal(fake.world.assessments.size, 1);
    assert.equal(fake.world.scans.size, 3);
  });
});

test('a rate-limited scan is waited for and recovers', async () => {
  const limited = {
    status: 'rate_limited',
    reasoning: { code: 'rate_limited', limit_kind: 'account_quota_limited', retry_after: '2026-12-07T10:00:00Z' },
  };
  await withApi(
    {
      scripts: {
        'external-flow-analysis': [
          'running',
          limited,
          limited,
          limited,
          'running',
          { status: 'completed', incomplete_units: [], analysis_complete: true },
        ],
      },
    },
    async (fake, url) => {
      const fx = fixture();
      const { code, lines } = await run(fx.write(url));
      assert.equal(code, EXIT.complete, lines.join('\n'));
      const summary = readSummary(fx.root);
      const scan = summary.scans.find((item) => item.workflow === 'external-flow-analysis');
      assert.equal(scan.throttle.episodes, 1);
      assert.deepEqual(scan.throttle.kinds, ['account_quota_limited']);
      assert.ok(scan.throttle.totalWaitMs >= 0);
      assert.ok(lines.some((line) => /waiting on a provider limit/.test(line)));
    }
  );
});

test('a rate-limit wait longer than the limit pauses the campaign; a re-run continues', async () => {
  const limited = { status: 'rate_limited', reasoning: { code: 'rate_limited', limit_kind: 'rate_limited' } };
  const script = [
    limited,
    ...Array(40).fill(limited),
    'running',
    { status: 'completed', incomplete_units: [], analysis_complete: true },
  ];
  await withApi({ scripts: { 'external-flow-analysis': script } }, async (fake, url) => {
    const fx = fixture({ overrides: { limits: { maxRateLimitWaitSeconds: 0.02 } } });
    const first = await run(fx.write(url));
    assert.equal(first.code, EXIT.pausedOnLimit, first.lines.join('\n'));
    assert.match(readState(fx.root).pause.message, /longer than limits.maxRateLimitWaitSeconds/);
    const limitedScan = [...fake.world.scans.values()].find((scan) => scan.workflowName === 'external-flow-analysis');
    assert.equal(limitedScan.patches, undefined, 'the waiting scan is left to the engine');
    fx.campaign.limits = { maxRateLimitWaitSeconds: 60 };
    const second = await run(fx.write(url));
    assert.equal(second.code, EXIT.complete, second.lines.join('\n'));
    assert.equal(fake.world.scans.size, 3);
    assert.equal(readState(fx.root).pause, null);
  });
});

test('a scan finished with incomplete units joins the assessment and is listed', async () => {
  const incomplete = {
    status: 'completed',
    analysis_complete: false,
    incomplete_units: [
      {
        unit_id: 'u-7',
        scope: 'src/payments',
        workflow: 'w',
        status: 'not_started',
        reason: 'job limit reached',
        attempts: 0,
      },
    ],
  };
  await withApi({ scripts: { 'security-coverage-business-logic': ['running', incomplete] } }, async (fake, url) => {
    const fx = fixture();
    const { code, lines } = await run(fx.write(url));
    assert.equal(code, EXIT.completeWithIncompleteUnits, lines.join('\n'));
    const scan = [...fake.world.scans.values()].find(
      (item) => item.workflowName === 'security-coverage-business-logic'
    );
    const assessment = [...fake.world.assessments.values()][0];
    assert.ok(assessment.body.scanIds.includes(String(scan.id)));
    const summary = readSummary(fx.root);
    assert.equal(summary.totals.scansCompletedIncomplete, 1);
    assert.equal(summary.notAnalysed.incompleteUnits.length, 1);
    assert.equal(summary.notAnalysed.incompleteUnits[0].unit_id, 'u-7');
    assert.match(fs.readFileSync(path.join(fx.root, 'out', 'campaign-summary.md'), 'utf8'), /u-7/);
  });
});

test('a transient failure is resumed only when the campaign allows it', async () => {
  const transient = { status: 'failed', reasoning: { error: 'Diagnostic: network_error' } };
  await withApi({ scripts: { 'external-flow-analysis': ['running', transient] } }, async (fake, url) => {
    const fx = fixture({ overrides: { limits: { resumeTransientFailures: true } } });
    const { code, lines } = await run(fx.write(url));
    assert.equal(code, EXIT.complete, lines.join('\n'));
    const scan = [...fake.world.scans.values()].find((item) => item.workflowName === 'external-flow-analysis');
    assert.deepEqual(scan.patches, ['pending']);
  });
  await withApi({ scripts: { 'external-flow-analysis': ['running', transient] } }, async (fake, url) => {
    const fx = fixture();
    const { code } = await run(fx.write(url));
    assert.equal(code, EXIT.completeWithIncompleteUnits);
    const scan = [...fake.world.scans.values()].find((item) => item.workflowName === 'external-flow-analysis');
    assert.equal(scan.patches, undefined);
  });
});

test('--dry-run resolves and prints the plan but creates and writes nothing', async () => {
  await withApi({}, async (fake, url) => {
    const fx = fixture();
    const loaded = fx.write(url);
    const { code, lines } = await run(loaded, { dryRun: true });
    assert.equal(code, EXIT.complete);
    assert.equal(fake.mutations().length, 0);
    assert.ok(!fs.existsSync(path.join(fx.root, 'out')), 'no output directory');
    const plan = JSON.parse(lines.find((line) => line.startsWith('{')));
    assert.equal(plan.scans.length, 3);
    assert.equal(plan.scans[0].body.configuration.source_revision.commit, COMMIT);
    assert.match(plan.scans[0].body.severity_ranker, /sha256/);
  });
});

test('--until 1 creates at most maxConcurrent scans; the full run launches the rest', async () => {
  await withApi({}, async (fake, url) => {
    const fx = fixture();
    const loaded = fx.write(url);
    const first = await run(loaded, { until: 1 });
    assert.equal(first.code, EXIT.complete);
    assert.equal(fake.world.scans.size, 2);
    const second = await run(loaded);
    assert.equal(second.code, EXIT.complete, second.lines.join('\n'));
    assert.equal(fake.world.scans.size, 3);
  });
});

test('--status is read-only and --stop pauses running scans; a re-run resumes them', async () => {
  await withApi({ scripts: { 'external-flow-analysis': Array(400).fill('running') } }, async (fake, url) => {
    const fx = fixture({ workflows: ['external-flow-analysis'] });
    const loaded = fx.write(url);
    const first = await run(loaded, { until: 1 });
    assert.equal(first.code, EXIT.complete);
    const statePath = path.join(fx.root, 'out', 'campaign-state.json');
    const stateBefore = fs.readFileSync(statePath, 'utf8');
    const mutationsBefore = fake.mutations().length;
    const lines = [];
    const common = { campaign: loaded.campaign, stdout: (line) => lines.push(line), retryDelayMs: 1 };
    assert.equal(await campaignStatus(common), EXIT.complete);
    assert.equal(fs.readFileSync(statePath, 'utf8'), stateBefore);
    assert.equal(fake.mutations().length, mutationsBefore);
    assert.ok(lines.some((line) => /external-flow-analysis#1/.test(line)));

    assert.equal(await stopCampaign(common), EXIT.complete);
    const scan = [...fake.world.scans.values()][0];
    assert.deepEqual(scan.patches, ['paused']);
    fake.world.scripts['external-flow-analysis'] = null;
    scan.resumeScript = ['running', { status: 'completed', incomplete_units: [], analysis_complete: true }];
    const second = await run(loaded);
    assert.equal(second.code, EXIT.complete, second.lines.join('\n'));
    assert.deepEqual(scan.patches, ['paused', 'pending']);
    assert.ok(!fs.existsSync(path.join(fx.root, 'out', 'stop-request.json')));
  });
});

test('an assessment field the API does not keep leaves the assessment stopped', async () => {
  await withApi({}, async (fake, url) => {
    const fx = fixture();
    const loaded = fx.write(url);
    const original = fake.world.assessments.set.bind(fake.world.assessments);
    fake.world.assessments.set = (key, value) => {
      delete value.body.attackerModel;
      return original(key, value);
    };
    const { code, lines } = await run(loaded);
    assert.equal(code, EXIT.error);
    assert.match(lines.join('\n'), /did not keep attackerModel/);
    const assessment = [...fake.world.assessments.values()][0];
    assert.equal(assessment.started, false);
  });
});

test('the API token is sent but never printed or stored', async () => {
  await withApi({}, async (fake, url) => {
    const fx = fixture({ overrides: { api: { tokenEnv: 'CAMPAIGN_TEST_TOKEN' } } });
    fx.write(url);
    const token = 'tok-ABCDEF123456-secret';
    const result = await runCli([fx.file], { CAMPAIGN_TEST_TOKEN: token });
    assert.equal(result.code, EXIT.complete, result.stdout + result.stderr);
    assert.ok(fake.world.requests.every((request) => request.authorization === `Bearer ${token}`));
    assert.ok(!result.stdout.includes(token) && !result.stderr.includes(token));
    for (const file of listFiles(path.join(fx.root, 'out'))) {
      assert.ok(!fs.readFileSync(file, 'utf8').includes(token), file);
    }
  });
});

function listFiles(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? listFiles(full) : [full];
  });
}

function runCli(args, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [RUNNER, ...args], { env: { ...process.env, ...env } });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

test('no account label or e-mail address reaches stdout, stderr or any output file', async () => {
  await withApi({}, async (fake, url) => {
    const fx = fixture();
    fx.write(url);
    const result = await runCli([fx.file]);
    assert.equal(result.code, EXIT.complete, result.stdout + result.stderr);
    for (const secret of [ACCOUNT_LABEL, ACCOUNT_EMAIL]) {
      assert.ok(!result.stdout.includes(secret), `stdout leaks ${secret}`);
      assert.ok(!result.stderr.includes(secret), `stderr leaks ${secret}`);
      for (const file of listFiles(path.join(fx.root, 'out'))) {
        assert.ok(!fs.readFileSync(file, 'utf8').includes(secret), `${file} leaks ${secret}`);
      }
    }
    assert.match(result.stdout, /acct-1|Preflight passed/);
    assert.equal(readState(fx.root).resolved.accountId, 'acct-1');
    const status = await runCli([fx.file, '--status', '--json']);
    assert.equal(status.code, EXIT.complete);
    assert.ok(!status.stdout.includes(ACCOUNT_LABEL) && !status.stdout.includes(ACCOUNT_EMAIL));
  });
});

test('the CLI rejects bad arguments with exit code 2', async () => {
  const result = await runCli(['--phase', '9', 'x.json']);
  assert.equal(result.code, EXIT.usage);
  assert.match(result.stderr, /--phase needs a phase number/);
  const missing = await runCli(['/nonexistent/campaign.json']);
  assert.equal(missing.code, EXIT.usage);
});

test('the redactor removes known secrets and e-mail shapes from logs', () => {
  const redactor = createRedactor();
  redactor.add('Team Account Seven');
  const lines = [];
  const log = createLogger({ stdout: (line) => lines.push(line), redactor });
  log.info('x', 'account Team Account Seven <someone@example.org> used', { note: 'Team Account Seven' });
  assert.ok(lines.every((line) => !line.includes('Team Account Seven') && !line.includes('someone@example.org')));
  assert.equal(log.events[0].note, '[redacted]');
});

test('requests never leave the API base URL', async () => {
  const { createApiClient } = await import('../lib/api.mjs');
  const client = createApiClient({
    baseUrl: 'http://127.0.0.1:9',
    fetchImpl: () => assert.fail('no request expected'),
  });
  await assert.rejects(client.get('http://evil.example/api/x'), /outside the API/);
  await assert.rejects(client.get('/api/../../x'), /outside the API/);
  await assert.rejects(client.scopedFetch('http://evil.example/api/x'), /outside the API base URL/);
  assert.ok(baseUrl.startsWith('http://127.0.0.1:'));
});
