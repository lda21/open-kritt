// An in-memory stand-in for the open-kritt API, just large enough to drive the campaign
// runner. Scans and assessments advance one scripted step per GET.
import { createHash } from 'node:crypto';
import http from 'node:http';

export const WORKFLOW_NAMES = [
  'external-flow-analysis',
  'security-coverage-authn-authz',
  'security-coverage-business-logic',
  'security-coverage-config-secrets',
  'security-coverage-dependencies',
  'security-coverage-cryptography',
  'security-coverage-availability',
  'security-coverage-controls-logging',
  'security-coverage-infrastructure',
  'security-coverage-cross-component',
];

export const ACCOUNT_LABEL = 'Alice Work Account';
export const ACCOUNT_EMAIL = 'alice.private@example.com';

const COMPLETE = { status: 'completed', incomplete_units: [], analysis_complete: true };

function sha256(text) {
  return createHash('sha256').update(text).digest('hex');
}

function page(items, query) {
  const pageNumber = Number(query.get('page') || 1);
  const pageSize = Number(query.get('pageSize') || 50);
  const start = (pageNumber - 1) * pageSize;
  return {
    items: items.slice(start, start + pageSize),
    page: pageNumber,
    pageSize,
    totalItems: items.length,
    totalPages: Math.max(1, Math.ceil(items.length / pageSize)),
  };
}

export function createFakeApi(options = {}) {
  const world = {
    requests: [],
    settings: options.settings || {
      disableScanWebTools: { value: true, source: 'runtime_config' },
      cyberSafetyRetryCount: { value: 0, source: 'default' },
      retryCount: { value: 2, source: 'default' },
    },
    workflows: (options.workflows || WORKFLOW_NAMES).map((name, index) => ({ id: String(index + 1), name, extra: [] })),
    rankers: [{ id: '2', name: 'Neutral application security severity', mode: 'neutral', content: 'neutral rules' }],
    postScripts: [{ id: '7', name: 'Triage note' }],
    catalog: {
      providers: [
        {
          provider: 'codex',
          input: 'select',
          status: 'ready',
          models: [{ id: 'test-model', thinkingEfforts: ['medium', 'high'], accessPrograms: ['daybreak_blue'] }],
        },
      ],
    },
    accounts: {
      providers: [
        {
          id: 'codex',
          accounts: [
            { id: 'acct-1', label: ACCOUNT_LABEL, email: ACCOUNT_EMAIL, active: true, statusKind: 'available' },
          ],
        },
      ],
    },
    localRepos: [{ name: options.snapshotFolder || 'svc@0123456789ab' }],
    fileCount: options.fileCount ?? 3,
    scripts: options.scripts || {},
    assessmentScript: options.assessmentScript || [
      { status: 'running', stage: 'collect' },
      { status: 'running', stage: 'validation' },
      { status: 'completed', stage: 'completed' },
    ],
    scans: new Map(),
    assessments: new Map(),
    nextScanId: 100,
    nextAssessmentId: 7,
    nextToolRunId: 1,
    failPostOnce: options.failPostOnce || null,
  };

  function scanView(scan) {
    const step = scan.script[Math.min(scan.step, scan.script.length - 1)];
    const status = typeof step === 'string' ? step : step.status;
    const view = {
      id: String(scan.id),
      repoFull: scan.body.repo_full,
      repoKind: 'local',
      repoScope: scan.body.repo_scope,
      commitSha: 'LOCAL_SNAPSHOT',
      configuration: scan.body.configuration,
      sourceRevision: { commit: scan.body.configuration.source_revision.commit },
      model: scan.body.model,
      modelProvider: scan.body.model_provider,
      harness: scan.body.harness,
      codexAccessProgram: scan.body.codex_access_program ?? null,
      severityRankerMode: scan.body.severity_ranker_mode,
      agentSkillIds: scan.body.agentSkillIds,
      workflowId: String(scan.body.workflowId),
      workflowName: scan.workflowName,
      status,
      jobLimit: scan.body.jobLimit ?? null,
      jobsStarted: scan.step * 3,
      reasoning: typeof step === 'object' ? (step.reasoning ?? null) : null,
      statusSummary: {
        canResume: ['failed', 'paused', 'stopped'].includes(status),
        totalAttempts: scan.step * 3,
        completedAttempts: scan.step * 3,
        failedAttempts: 0,
        activeJobCount: 1,
        activeJobs: [{ id: '1', codexAccountEmail: ACCOUNT_EMAIL, codexAccountId: 'acct-1' }],
        latestError: typeof step === 'object' && step.latestError ? step.latestError : null,
      },
      insertedAt: scan.insertedAt,
      updatedAt: new Date().toISOString(),
    };
    if (typeof step === 'object') {
      if ('incomplete_units' in step) view.incomplete_units = step.incomplete_units;
      if ('analysis_complete' in step) view.analysis_complete = step.analysis_complete;
    }
    if (scan.override) Object.assign(view, scan.override);
    return view;
  }

  function assessmentView(assessment) {
    let view = { status: assessment.status, stage: assessment.stage };
    if (assessment.started && assessment.status !== 'stopped') {
      const step = world.assessmentScript[Math.min(assessment.step, world.assessmentScript.length - 1)];
      view = { ...step };
      assessment.status = view.status;
      assessment.stage = view.stage;
    }
    return {
      id: String(assessment.id),
      name: assessment.body.name,
      status: view.status,
      stage: view.stage,
      scanIds: assessment.body.scanIds.map(String),
      asvsLevel: assessment.body.asvsLevel,
      configuration: {
        deploymentContext: assessment.body.deploymentContext ?? '',
        attackerModel: assessment.body.attackerModel ?? '',
        codexAccessProgram: assessment.body.codexAccessProgram ?? null,
        severityRankerId: assessment.body.severityRankerId ?? null,
      },
      error: view.error ?? null,
      counts: {
        findings: { total: 2, canonical: 1, byVerdict: { confirmed: 1 } },
        requirements: { total: 3, pass: 1, fail: 1, not_tested: 1 },
        jobs: [
          {
            stage: view.stage,
            jobs: 2 + assessment.step,
            modelJobs: 2,
            byStatus: { completed: 2 },
            attempts: 2,
            runTimeMs: 5000,
          },
        ],
      },
      toolRuns: assessment.toolRuns,
      startedAt: assessment.started ? assessment.insertedAt : null,
      completedAt: view.status === 'completed' ? new Date().toISOString() : null,
    };
  }

  function send(res, status, body, type = 'application/json') {
    res.writeHead(status, { 'Content-Type': type });
    res.end(type === 'application/json' ? JSON.stringify(body) : body);
  }

  async function readBody(req) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const text = Buffer.concat(chunks).toString('utf8');
    return text ? JSON.parse(text) : {};
  }

  async function handle(req, res) {
    const url = new URL(req.url, 'http://fake');
    const { pathname } = url;
    const query = url.searchParams;
    world.requests.push({ method: req.method, path: pathname, authorization: req.headers.authorization ?? null });
    const body = ['POST', 'PATCH'].includes(req.method) ? await readBody(req) : null;
    let match;

    if (req.method === 'GET' && pathname === '/api/health') return send(res, 200, { status: 'ok' });
    if (req.method === 'GET' && pathname === '/api/settings') return send(res, 200, { settings: world.settings });
    if (req.method === 'GET' && pathname === '/api/workflows') return send(res, 200, world.workflows);
    if (req.method === 'GET' && pathname === '/api/severity-rankers') return send(res, 200, world.rankers);
    if (req.method === 'GET' && pathname === '/api/post-scripts') return send(res, 200, world.postScripts);
    if (req.method === 'GET' && pathname === '/api/model-catalog') return send(res, 200, world.catalog);
    if (req.method === 'GET' && pathname === '/api/accounts') return send(res, 200, world.accounts);
    if (req.method === 'GET' && pathname === '/api/local-repos') return send(res, 200, world.localRepos);
    if ((match = /^\/api\/local-repos\/([^/]+)\/stats$/.exec(pathname)) && req.method === 'GET') {
      return send(res, 200, {
        name: decodeURIComponent(match[1]),
        fileCount: world.fileCount,
        complete: true,
        snapshotIssues: [],
      });
    }

    if (pathname === '/api/scans' && req.method === 'GET') {
      const all = [...world.scans.values()].map((scan) => scanView(scan));
      const status = query.get('status');
      const filtered =
        status === 'running' ? all.filter((scan) => ['running', 'post_processing'].includes(scan.status)) : all;
      return send(res, 200, query.has('page') ? { ...page(filtered, query), runningCount: 0 } : filtered);
    }
    if (pathname === '/api/scans' && req.method === 'POST') {
      const id = world.nextScanId++;
      const workflow = world.workflows.find((item) => item.id === String(body.workflowId));
      const scan = {
        id,
        body,
        workflowName: workflow?.name,
        script: world.scripts[workflow?.name] || ['running', COMPLETE],
        step: 0,
        insertedAt: new Date().toISOString(),
      };
      world.scans.set(String(id), scan);
      if (world.failPostOnce === 'scan') {
        world.failPostOnce = null;
        req.socket.destroy();
        return undefined;
      }
      return send(res, 201, scanView(scan));
    }
    if ((match = /^\/api\/scans\/(\d+)$/.exec(pathname))) {
      const scan = world.scans.get(match[1]);
      if (!scan) return send(res, 404, { error: 'Scan not found.' });
      if (req.method === 'GET') {
        const view = scanView(scan);
        if (!scan.override) scan.step += 1;
        return send(res, 200, view);
      }
      if (req.method === 'PATCH') {
        scan.patches = [...(scan.patches || []), body.status];
        if (body.status === 'pending') {
          scan.override = null;
          scan.script = scan.resumeScript || ['running', COMPLETE];
          scan.step = 0;
        } else scan.override = { status: body.status };
        return send(res, 200, scanView(scan));
      }
    }
    if (/^\/api\/scans\/(\d+)\/audit-events$/.test(pathname)) {
      return send(res, 200, {
        items: [
          {
            id: '1',
            event: 'attempt_finished',
            payload: { usage: { input_tokens: 100, output_tokens: 20, total_tokens: 120 } },
          },
        ],
        nextCursor: null,
      });
    }

    if (pathname === '/api/assessments' && req.method === 'POST') {
      const id = world.nextAssessmentId++;
      const assessment = {
        id,
        body,
        status: body.autoStart === false ? 'stopped' : 'pending',
        stage: 'collect',
        toolRuns: [],
        step: 0,
        started: body.autoStart !== false,
        insertedAt: new Date().toISOString(),
      };
      world.assessments.set(String(id), assessment);
      if (world.failPostOnce === 'assessment') {
        world.failPostOnce = null;
        req.socket.destroy();
        return undefined;
      }
      return send(res, 201, assessmentView(assessment));
    }
    if (pathname === '/api/assessments' && req.method === 'GET') {
      return send(
        res,
        200,
        page(
          [...world.assessments.values()].map((item) => ({
            id: String(item.id),
            name: item.body.name,
            status: item.status,
          })),
          query
        )
      );
    }
    if ((match = /^\/api\/assessments\/(\d+)(\/.*)?$/.exec(pathname))) {
      const assessment = world.assessments.get(match[1]);
      if (!assessment) return send(res, 404, { error: 'Assessment not found.' });
      const sub = match[2] || '';
      if (!sub && req.method === 'GET') {
        const view = assessmentView(assessment);
        if (assessment.started && assessment.status !== 'stopped') assessment.step += 1;
        return send(res, 200, view);
      }
      if (!sub && req.method === 'PATCH') {
        if (body.status === 'pending') {
          assessment.started = true;
          assessment.status = 'pending';
        } else {
          assessment.status = body.status;
          assessment.started = body.status !== 'stopped' && assessment.started;
          if (body.status === 'stopped') assessment.wasStopped = true;
        }
        return send(res, 200, { id: String(assessment.id), status: assessment.status });
      }
      if (sub === '/tool-runs' && req.method === 'POST') {
        if (assessment.started)
          return send(res, 409, { error: 'Tool output can only be added before the assessment starts collecting.' });
        const content = typeof body.content === 'string' ? body.content : JSON.stringify(body.content);
        const run = {
          id: String(world.nextToolRunId++),
          toolName: body.toolName,
          category: body.category || 'sca',
          rawSha256: sha256(content),
        };
        assessment.toolRuns.push(run);
        return send(res, 201, run);
      }
      if (sub === '/tool-runs' && req.method === 'GET') return send(res, 200, assessment.toolRuns);
      if (sub === '/report' && req.method === 'GET') {
        if (assessment.status !== 'completed') return send(res, 409, { error: 'The report is not available yet.' });
        if (query.get('format') === 'markdown')
          return send(res, 200, '# Report\n\nAll good.\n', 'text/markdown; charset=utf-8');
        return send(res, 200, {
          report_version: 1,
          analysis_completeness: options.reportCompleteness || { status: 'complete', statement: 'ok' },
          limitations: ['static analysis only'],
        });
      }
      if (sub === '/findings') return send(res, 200, page([{ id: '1', validationVerdict: 'confirmed' }], query));
      if (sub === '/requirements') return send(res, 200, page([{ requirementId: 'V1.1.1', status: 'pass' }], query));
      if (sub === '/jobs')
        return send(
          res,
          200,
          page([{ id: '1', stage: 'validation', status: 'completed', attempts: 1, rateLimitDeferrals: 1 }], query)
        );
      if (sub === '/audit-events') {
        return send(res, 200, {
          items: [
            {
              id: '9',
              event: 'attempt_finished',
              payload: { usage: { input_tokens: 50, output_tokens: 5, total_tokens: 55 } },
            },
          ],
          nextCursor: null,
        });
      }
    }
    return send(res, 404, { error: 'Not found.' });
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((error) => send(res, 500, { error: error.message }));
  });
  return {
    world,
    async start() {
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
      return `http://127.0.0.1:${server.address().port}`;
    },
    async close() {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
    },
    mutations() {
      return world.requests.filter((request) => request.method !== 'GET');
    },
  };
}
