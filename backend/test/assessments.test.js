import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { createApp } from '../src/app.js';
import { prisma } from '../src/db.js';
import {
  ASSESSMENT_STATUSES,
  ASSESSMENT_TRANSITIONS,
  DEFAULT_ASSESSMENT_ITEM_PAGE_SIZE,
  DEFAULT_ASSESSMENT_JOB_LIMIT,
  DEFAULT_TOOL_CATEGORY,
  MAX_ASSESSMENT_PAGE_SIZE,
  MAX_DEPLOYMENT_CONTEXT_CHARS,
  MAX_MEMBER_SCANS,
  MAX_TOOL_CONTENT_BYTES,
  REDACTED,
  TOOL_INPUT_FORMATS,
  ToolContentTooLargeError,
  assessmentCounts,
  assessmentTransitionAllowed,
  checkMemberScans,
  compareRequirementIds,
  configurationView,
  filterAndSortRequirements,
  initialAssessmentStatus,
  pageEnvelope,
  parseAssessmentListQuery,
  parseFindingQuery,
  parseJobQuery,
  parsePagination,
  parsePositiveId,
  parseReportFormat,
  parseRequirementQuery,
  sanitizeToolRaw,
  secretMasker,
  NOT_TESTED_REASONS,
  serializeAssessment,
  serializeFinding,
  serializeJob,
  serializeRequirement,
  serializeToolRun,
  toolContentShapeError,
  validateAssessmentCreate,
  validateAssessmentPatch,
  validateToolRunInput,
} from '../src/lib/assessments.js';
import { ValidationError } from '../src/lib/validation.js';
import { addToolRun, changeAssessmentStatus, createAssessment, deleteAssessment } from '../src/routes/assessments.js';

// Placeholder, low-entropy stand-ins for secret values found by a scanner.
const PLACEHOLDER_SECRET = 'xxxx-xxxx-xxxx-xxxx';
const OTHER_PLACEHOLDER = 'yyyy-yyyy-yyyy';

const MODEL_FIELDS = Object.freeze({ model: 'example/model', modelProvider: 'openrouter', harness: 'codex' });

// Matches a ValidationError whose field messages match `pattern`.
function validationMatching(pattern) {
  return (error) => {
    assert.ok(error instanceof ValidationError, `expected ValidationError, got ${error}`);
    assert.match(error.errors.map((item) => item.message).join(' '), pattern);
    return true;
  };
}

function fieldsOf(fn) {
  try {
    fn();
  } catch (error) {
    assert.ok(error instanceof ValidationError, `expected ValidationError, got ${error}`);
    return error.errors.map((item) => item.field);
  }
  assert.fail('expected a ValidationError');
}

function sha256(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function npmAuditReport() {
  return {
    auditReportVersion: 2,
    vulnerabilities: {
      'example-parser': {
        name: 'example-parser',
        severity: 'high',
        via: [{ source: 1001, title: 'Prototype pollution', url: 'https://example.invalid/advisory/1001' }],
        range: '<1.2.6',
        fixAvailable: true,
      },
    },
    metadata: { dependencies: { total: 3 } },
  };
}

// Minimal Prisma transaction client for the route helpers.
function fakeTx(overrides = {}) {
  const calls = [];
  const record =
    (name, result) =>
    async (...args) => {
      calls.push([name, ...args]);
      return typeof result === 'function' ? result(...args) : result;
    };
  const tx = {
    calls,
    $queryRaw: record('$queryRaw', []),
    scan: { findMany: record('scan.findMany', overrides.scans ?? []) },
    severityRanker: { findUnique: record('severityRanker.findUnique', overrides.ranker ?? null) },
    modelCatalog: { findUnique: record('modelCatalog.findUnique', null) },
    securityAssessment: {
      findUnique: record('securityAssessment.findUnique', overrides.assessment ?? null),
      create: record('securityAssessment.create', ({ data }) => ({ id: 41n, ...data })),
      update: record('securityAssessment.update', ({ data }) => ({ ...(overrides.assessment || {}), ...data })),
      delete: record('securityAssessment.delete', {}),
    },
    assessmentJob: {
      count: record('assessmentJob.count', overrides.jobCount ?? 0),
      updateMany: record('assessmentJob.updateMany', { count: 2 }),
    },
    assessmentToolRun: {
      create:
        overrides.toolRunCreate ??
        record('assessmentToolRun.create', ({ data }) => ({ id: 9n, createdAt: null, ...data })),
    },
  };
  return tx;
}

function callsNamed(tx, name) {
  return tx.calls.filter((call) => call[0] === name);
}

async function withServer(fn) {
  const server = createApp().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  try {
    return await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
}

function stub(t, target, key, value) {
  const original = target[key];
  target[key] = value;
  t.after(() => {
    target[key] = original;
  });
}

// ---------------------------------------------------------------------------
// Ids, create validation and member scans
// ---------------------------------------------------------------------------

test('positive ids accept decimal strings, numbers and bigints within the bigint range only', () => {
  assert.equal(parsePositiveId('42'), 42n);
  assert.equal(parsePositiveId(' 7 '), 7n);
  assert.equal(parsePositiveId(3), 3n);
  assert.equal(parsePositiveId(5n), 5n);
  assert.equal(parsePositiveId('9223372036854775807'), 9223372036854775807n);
  for (const bad of ['0', '-1', '01', '1.5', '1e3', 'abc', '', '9223372036854775808', 1.5, 2 ** 60, null, {}, []]) {
    assert.equal(parsePositiveId(bad), null, `rejects ${String(bad)}`);
  }
});

test('create validation normalizes a minimal request and applies defaults', () => {
  const input = validateAssessmentCreate({ name: '  Release review  ', scanIds: ['12', 3, '7'], ...MODEL_FIELDS });
  assert.equal(input.name, 'Release review');
  assert.deepEqual(input.scanIds, [3n, 7n, 12n]);
  assert.equal(input.asvsLevel, 2);
  assert.equal(input.severityRankerId, null);
  assert.equal(input.autoStart, true);
  assert.deepEqual(input.selection, {
    model: 'example/model',
    modelProvider: 'openrouter',
    harness: 'codex',
    thinkingEffort: 'medium',
  });
  assert.deepEqual(input.configuration, {
    stages: { dedupe: true, validation: true, ranking: true, requirements: true },
    job_limit: DEFAULT_ASSESSMENT_JOB_LIMIT,
    severity_ranker_id: null,
    deployment_context: '',
    attacker_model: '',
  });
});

test('create validation accepts snake_case keys and every optional field', () => {
  const input = validateAssessmentCreate({
    name: 'Quarterly',
    scan_ids: [5],
    asvs_level: '3',
    severity_ranker_id: '9',
    job_limit: 10,
    stages: { dedupe: false, ranking: false },
    deployment_context: 'Internal\u0000 network only. ',
    attacker_model: ' Anonymous internet users\u0000 and self-registered accounts ',
    auto_start: false,
    model: 'example/model',
    model_provider: 'openrouter',
    harness: 'codex',
    thinking_effort: 'high',
  });
  assert.equal(input.asvsLevel, 3);
  assert.equal(input.severityRankerId, 9n);
  assert.equal(input.autoStart, false);
  assert.deepEqual(input.configuration, {
    stages: { dedupe: false, validation: true, ranking: false, requirements: true },
    job_limit: 10,
    severity_ranker_id: '9',
    deployment_context: 'Internal network only.',
    attacker_model: 'Anonymous internet users and self-registered accounts',
  });
  assert.equal(input.selection.thinkingEffort, 'high');
});

test('create validation reports every problem at once', () => {
  const fields = fieldsOf(() =>
    validateAssessmentCreate({
      name: '   ',
      scanIds: [0, 'x', 1, 1],
      asvsLevel: 4,
      severityRankerId: -1,
      jobLimit: 0,
      stages: { unknown: true, ranking: 'no' },
      deploymentContext: 'x'.repeat(MAX_DEPLOYMENT_CONTEXT_CHARS + 1),
      autoStart: 'yes',
    })
  );
  assert.deepEqual(fields, [
    'name',
    'scanIds[0]',
    'scanIds[1]',
    'scanIds[3]',
    'asvsLevel',
    'severityRankerId',
    'jobLimit',
    'stages.unknown',
    'stages.ranking',
    'deploymentContext',
    'autoStart',
    'model',
    'harness',
  ]);
});

test('create validation bounds the member scan list and rejects non-object bodies', () => {
  assert.ok(fieldsOf(() => validateAssessmentCreate({ name: 'a', scanIds: [], ...MODEL_FIELDS })).includes('scanIds'));
  const tooMany = Array.from({ length: MAX_MEMBER_SCANS + 1 }, (_, index) => index + 1);
  assert.deepEqual(
    fieldsOf(() => validateAssessmentCreate({ name: 'a', scanIds: tooMany, ...MODEL_FIELDS })),
    ['scanIds']
  );
  assert.deepEqual(
    fieldsOf(() => validateAssessmentCreate({ name: 'a', scanIds: '1', ...MODEL_FIELDS })),
    ['scanIds']
  );
  assert.deepEqual(
    fieldsOf(() => validateAssessmentCreate({ name: 'a', scanIds: [1], stages: [true], ...MODEL_FIELDS })),
    ['stages']
  );
  assert.deepEqual(
    fieldsOf(() => validateAssessmentCreate({ name: 'a'.repeat(201), scanIds: [1], ...MODEL_FIELDS })),
    ['name']
  );
  const fields = fieldsOf(() => validateAssessmentCreate(['not', 'an', 'object']));
  assert.ok(fields.includes('name') && fields.includes('scanIds') && fields.includes('model'));
});

test('member scans must exist, be completed and share one repository revision', () => {
  const scan = (id, overrides = {}) => ({
    id: BigInt(id),
    status: 'completed',
    repoFull: 'example/app',
    commitSha: 'a'.repeat(40),
    ...overrides,
  });
  assert.deepEqual(checkMemberScans([1n, 2n], [scan(2), scan(1)]), {
    repoFull: 'example/app',
    commitSha: 'a'.repeat(40),
  });
  assert.throws(() => checkMemberScans([1n, 3n], [scan(1)]), validationMatching(/not found: 3/));
  assert.throws(
    () => checkMemberScans([1n, 2n], [scan(1), scan(2, { status: 'running' })]),
    validationMatching(/not completed: 2/)
  );
  assert.throws(
    () => checkMemberScans([1n, 2n], [scan(1), scan(2, { commitSha: 'b'.repeat(40) })]),
    validationMatching(/same repository and commit/)
  );
  assert.throws(
    () => checkMemberScans([1n, 2n], [scan(1), scan(2, { repoFull: 'example/other' })]),
    validationMatching(/same repository and commit/)
  );
});

test('member scans of local snapshots must agree on their declared source commit', () => {
  const scan = (id, overrides = {}) => ({
    id: BigInt(id),
    status: 'completed',
    repoFull: 'example/app',
    commitSha: 'a'.repeat(40),
    ...overrides,
  });
  const local = (id, commit, extra = {}) =>
    scan(id, {
      commitSha: 'LOCAL_SNAPSHOT',
      configuration: commit === undefined ? {} : { source_revision: { commit } },
      ...extra,
    });
  const sha = 'c'.repeat(40);
  assert.deepEqual(checkMemberScans([1n, 2n], [local(1, sha), local(2, sha.toUpperCase())]), {
    repoFull: 'example/app',
    commitSha: 'LOCAL_SNAPSHOT',
  });
  // An abbreviated declaration of the same commit is the same commit.
  assert.equal(checkMemberScans([1n, 2n], [local(1, sha), local(2, sha.slice(0, 12))]).commitSha, 'LOCAL_SNAPSHOT');
  assert.throws(
    () => checkMemberScans([1n, 2n], [local(1, sha), local(2, 'd'.repeat(40))]),
    validationMatching(/same source commit.*scan\(s\) 2/)
  );
  assert.throws(
    () => checkMemberScans([1n, 2n], [local(1, sha), local(2)]),
    validationMatching(/no declared commit: 2/)
  );
  // An invalid declaration counts as none.
  assert.throws(
    () => checkMemberScans([1n, 2n], [local(1, sha), local(2, 'not-a-sha')]),
    validationMatching(/no declared commit: 2/)
  );
  // Local scans without any declaration stay accepted (the report says the revision was not recorded).
  assert.deepEqual(checkMemberScans([1n, 2n], [local(1), local(2, undefined, { configuration: null })]), {
    repoFull: 'example/app',
    commitSha: 'LOCAL_SNAPSHOT',
  });
  // Remote scans ignore configuration.source_revision.
  assert.deepEqual(
    checkMemberScans([1n, 2n], [scan(1, { configuration: { source_revision: { commit: sha } } }), scan(2)]),
    { repoFull: 'example/app', commitSha: 'a'.repeat(40) }
  );
});

// ---------------------------------------------------------------------------
// Status changes
// ---------------------------------------------------------------------------

test('status transitions follow the documented table', () => {
  assert.equal(initialAssessmentStatus(true), 'pending');
  assert.equal(initialAssessmentStatus(false), 'stopped');
  const allowed = [];
  for (const from of ASSESSMENT_STATUSES) {
    for (const to of ASSESSMENT_STATUSES) {
      if (from !== to && assessmentTransitionAllowed(from, to)) allowed.push(`${from}->${to}`);
    }
    assert.ok(assessmentTransitionAllowed(from, from), 'repeating the current status is a no-op');
  }
  assert.deepEqual(allowed.sort(), [
    'failed->pending',
    'needs_decision->stopped',
    'pending->stopped',
    'running->stopped',
    'stopped->pending',
    'waiting_for_scans->stopped',
  ]);
  assert.deepEqual(ASSESSMENT_TRANSITIONS.completed, []);
  assert.equal(assessmentTransitionAllowed('unknown', 'pending'), false);
});

test('patch validation accepts only a known status', () => {
  assert.equal(validateAssessmentPatch({ status: 'stopped' }), 'stopped');
  assert.deepEqual(
    fieldsOf(() => validateAssessmentPatch({ status: 'paused', name: 'x' })),
    ['name', 'status']
  );
  assert.deepEqual(
    fieldsOf(() => validateAssessmentPatch(null)),
    ['status']
  );
});

// ---------------------------------------------------------------------------
// Tool-run input
// ---------------------------------------------------------------------------

test('tool-run input normalizes fields, defaults the category and hashes the uploaded content', () => {
  const report = npmAuditReport();
  const input = validateToolRunInput({
    toolName: ' npm ',
    toolVersion: '10.8.0',
    format: 'NPM-AUDIT',
    target: 'package-lock.json',
    content: report,
  });
  assert.equal(input.toolName, 'npm');
  assert.equal(input.inputFormat, 'npm-audit');
  assert.equal(input.category, 'sca');
  assert.equal(input.targetDescription, 'package-lock.json');
  assert.deepEqual(input.content, report);
  assert.equal(input.rawSha256, sha256(JSON.stringify(report)));
  assert.equal(input.rawBytes, Buffer.byteLength(JSON.stringify(report)));

  const text = '[\n  {"RuleID": "generic", "File": "app.env"}\n]\n';
  const fromString = validateToolRunInput({ tool_name: 'gitleaks', input_format: 'gitleaks', content: text });
  assert.equal(fromString.category, 'secrets');
  assert.equal(fromString.rawSha256, sha256(text), 'string content is hashed exactly as uploaded');
  assert.equal(fromString.rawBytes, Buffer.byteLength(text));
  assert.deepEqual(fromString.content, [{ RuleID: 'generic', File: 'app.env' }]);

  const explicit = validateToolRunInput({
    toolName: 'semgrep',
    format: 'sarif',
    category: 'SAST',
    content: { runs: [] },
  });
  assert.equal(explicit.category, 'sast');
  for (const format of TOOL_INPUT_FORMATS) assert.ok(DEFAULT_TOOL_CATEGORY[format], `${format} has a default`);
});

test('tool-run input rejects oversized content before parsing it', () => {
  const huge = `"${'x'.repeat(MAX_TOOL_CONTENT_BYTES)}"`;
  assert.throws(
    () => validateToolRunInput({ toolName: 't', format: 'sarif', content: huge }),
    ToolContentTooLargeError
  );
  const exact = `[${' '.repeat(MAX_TOOL_CONTENT_BYTES - 2)}]`;
  assert.equal(
    validateToolRunInput({ toolName: 't', format: 'gitleaks', content: exact }).rawBytes,
    MAX_TOOL_CONTENT_BYTES
  );
});

test('tool-run validation errors never echo the uploaded content', () => {
  const marker = `token=${PLACEHOLDER_SECRET}`;
  try {
    validateToolRunInput({ toolName: 'gitleaks', format: 'gitleaks', content: `[{"Secret": "${marker}"` });
    assert.fail('expected a ValidationError');
  } catch (error) {
    assert.ok(error instanceof ValidationError);
    assert.deepEqual(error.errors, [{ field: 'content', message: 'content is not valid JSON.' }]);
    assert.ok(!JSON.stringify(error.errors).includes(PLACEHOLDER_SECRET));
  }
});

test('tool-run validation lists field errors and per-format shape errors', () => {
  assert.deepEqual(
    fieldsOf(() =>
      validateToolRunInput({
        toolVersion: 'v'.repeat(101),
        format: 'xml',
        category: 'malware',
        target: 't'.repeat(1001),
        content: 42,
      })
    ),
    ['toolName', 'toolVersion', 'format', 'category', 'target', 'content']
  );
  const shapes = {
    sarif: { version: '2.1.0' },
    cyclonedx: { bomFormat: 'SPDX' },
    'osv-scanner': { results: {} },
    gitleaks: { leaks: [] },
    trivy: { Results: {} },
    'npm-audit': { auditReportVersion: 1, advisories: {} },
  };
  for (const [format, content] of Object.entries(shapes)) {
    assert.ok(toolContentShapeError(format, content), `${format} rejects a wrong shape`);
    assert.deepEqual(
      fieldsOf(() => validateToolRunInput({ toolName: 't', format, content })),
      ['content']
    );
  }
  const valid = {
    sarif: { runs: [] },
    cyclonedx: { bomFormat: 'CycloneDX', components: [] },
    'osv-scanner': { results: [] },
    gitleaks: [],
    trivy: { SchemaVersion: 2, ArtifactName: '.', Results: [] },
    'npm-audit': npmAuditReport(),
  };
  for (const [format, content] of Object.entries(valid)) assert.equal(toolContentShapeError(format, content), null);
  assert.equal(toolContentShapeError('gitleaks', { findings: [] }), null);
  assert.equal(toolContentShapeError('other', {}), 'Unsupported format.');
});

// ---------------------------------------------------------------------------
// Secret removal
// ---------------------------------------------------------------------------

test('gitleaks uploads lose secret-bearing fields and their values everywhere else', () => {
  const raw = [
    {
      RuleID: 'generic-api-key',
      File: 'config/app.env',
      StartLine: 3,
      Secret: PLACEHOLDER_SECRET,
      Match: `token = ${PLACEHOLDER_SECRET}`,
      Line: `token = ${PLACEHOLDER_SECRET} # local`,
      Message: 'add token',
      Author: 'someone',
      Email: 'someone@example.invalid',
      Description: `Detected ${PLACEHOLDER_SECRET} in a config file`,
      Tags: ['key', PLACEHOLDER_SECRET],
    },
  ];
  const before = structuredClone(raw);
  const { sanitized, removedCount } = sanitizeToolRaw('gitleaks', raw);
  assert.deepEqual(raw, before, 'the upload is not mutated');
  assert.ok(removedCount >= 1);
  const [finding] = sanitized;
  for (const key of ['Secret', 'Match', 'Line', 'Message', 'Author', 'Email']) assert.ok(!(key in finding), key);
  assert.equal(finding.File, 'config/app.env');
  assert.equal(finding.StartLine, 3);
  assert.equal(finding.Description, `Detected ${REDACTED} in a config file`);
  assert.deepEqual(finding.Tags, ['key', REDACTED]);
  assert.ok(!JSON.stringify(sanitized).includes(PLACEHOLDER_SECRET));
});

test('trivy uploads lose Match and Code and the matched text elsewhere', () => {
  const raw = {
    SchemaVersion: 2,
    Results: [
      {
        Target: 'deploy/settings.yaml',
        Secrets: [
          {
            RuleID: 'generic-secret',
            Match: `password: ${OTHER_PLACEHOLDER}`,
            Code: { Lines: [{ Number: 4, Content: `password: ${OTHER_PLACEHOLDER}` }] },
            Title: `Found password: ${OTHER_PLACEHOLDER}`,
          },
        ],
      },
    ],
  };
  const { sanitized, removedCount } = sanitizeToolRaw('trivy', raw);
  const [secret] = sanitized.Results[0].Secrets;
  assert.ok(removedCount >= 1);
  assert.ok(!('Match' in secret) && !('Code' in secret));
  assert.equal(secret.Title, `Found ${REDACTED}`);
  assert.equal(secret.RuleID, 'generic-secret');
  assert.ok(!JSON.stringify(sanitized).includes(OTHER_PLACEHOLDER));
});

function sarifLog() {
  return {
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'scanner' } },
        results: [
          {
            ruleId: 'rule-1',
            message: { text: `Hard-coded credential ${PLACEHOLDER_SECRET}` },
            partialFingerprints: { primary: 'fp-1' },
            fixes: [{ description: { text: 'remove it' } }],
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: 'src/settings.py' },
                  region: { startLine: 8, snippet: { text: `KEY = "${PLACEHOLDER_SECRET}"` } },
                  contextRegion: { startLine: 6, snippet: { text: 'context' } },
                },
              },
            ],
            properties: { note: `Hard-coded credential ${PLACEHOLDER_SECRET}` },
          },
        ],
      },
    ],
  };
}

test('SARIF uploads always lose snippets; secrets-category SARIF also loses messages and fingerprints', () => {
  const sast = sanitizeToolRaw('sarif', sarifLog(), { category: 'sast' });
  const [sastResult] = sast.sanitized.runs[0].results;
  const sastLocation = sastResult.locations[0].physicalLocation;
  assert.equal(sast.removedCount, 0);
  assert.ok(!('snippet' in sastLocation.region) && !('contextRegion' in sastLocation));
  assert.equal(sastLocation.region.startLine, 8);
  assert.equal(sastResult.message.text, `Hard-coded credential ${PLACEHOLDER_SECRET}`, 'SAST messages are kept');
  assert.deepEqual(sastResult.partialFingerprints, { primary: 'fp-1' });

  const secrets = sanitizeToolRaw('sarif', sarifLog(), { category: 'secrets' });
  const [result] = secrets.sanitized.runs[0].results;
  assert.ok(secrets.removedCount >= 1);
  assert.ok(!('partialFingerprints' in result) && !('fixes' in result));
  assert.notEqual(result.message.text, sastResult.message.text);
  assert.equal(result.properties.note, REDACTED);
  assert.ok(!JSON.stringify(secrets.sanitized).includes(PLACEHOLDER_SECRET));
});

const TOOL_FIXTURES = new URL('../../engine/tests/fixtures/assessments/tools/', import.meta.url);
const toolFixture = (name) => JSON.parse(readFileSync(new URL(name, TOOL_FIXTURES), 'utf8'));
const FIXTURE_SECRET = 'placeholder-credential-value-0000';
const SECRET_TRACES = [FIXTURE_SECRET, 'placeholder-metavar-value', 'placeholdersecrethash', 'dev@example.invalid'];

test('semgrep, dotnet-vulnerable and checkov are accepted formats with default categories', () => {
  assert.deepEqual(
    ['semgrep', 'dotnet-vulnerable', 'checkov'].map((format) => DEFAULT_TOOL_CATEGORY[format]),
    ['sast', 'sca', 'iac']
  );
  for (const [format, name, category] of [
    ['semgrep', 'semgrep.json', 'sast'],
    ['dotnet-vulnerable', 'dotnet-list-vulnerable.json', 'sca'],
    ['checkov', 'checkov.json', 'iac'],
  ]) {
    const input = validateToolRunInput({ toolName: format, format, content: toolFixture(name) });
    assert.equal(input.inputFormat, format);
    assert.equal(input.category, category);
  }
  const container = validateToolRunInput({
    toolName: 'trivy',
    format: 'trivy',
    category: 'container',
    content: toolFixture('trivy-image.json'),
  });
  assert.equal(container.category, 'container');
  for (const [format, content] of [
    ['semgrep', { results: 'x' }],
    ['dotnet-vulnerable', []],
    ['checkov', { results: {} }],
    ['checkov', [{ nope: 1 }]],
  ]) {
    assert.throws(() => validateToolRunInput({ toolName: 'x', format, content }), ValidationError, format);
  }
});

test('semgrep uploads lose matched lines, metavariables and secret-rule messages', () => {
  const raw = toolFixture('semgrep.json');
  const before = structuredClone(raw);
  const { sanitized, removedCount } = sanitizeToolRaw('semgrep', raw, { category: 'sast' });
  assert.deepEqual(raw, before, 'the upload is not mutated');
  assert.ok(removedCount >= 1);
  const text = JSON.stringify(sanitized);
  for (const trace of SECRET_TRACES) assert.ok(!text.includes(trace), trace);
  for (const result of sanitized.results) {
    assert.ok(!('lines' in result.extra) && !('metavars' in result.extra));
  }
  const [sqli, , secret] = sanitized.results;
  assert.equal(sqli.extra.message, before.results[0].extra.message, 'non-secret messages are kept');
  assert.equal(sqli.extra.severity, 'ERROR');
  assert.equal(secret.extra.message, 'Secret detection result; message removed at import.');
  assert.equal(secret.check_id, before.results[2].check_id);
  assert.equal(sanitized.results[1].extra.fingerprint, 'requires login', 'unrelated fields are not masked');
  assert.ok(!('message' in sanitized.errors[0]) && !('spans' in sanitized.errors[0]));

  const asSecrets = sanitizeToolRaw('semgrep', raw, { category: 'secrets' });
  for (const result of asSecrets.sanitized.results) {
    assert.equal(result.extra.message, 'Secret detection result; message removed at import.');
  }
});

test('checkov uploads lose code blocks and everything that quotes a secret', () => {
  const raw = toolFixture('checkov.json');
  const { sanitized, removedCount } = sanitizeToolRaw('checkov', raw);
  assert.ok(removedCount >= 1);
  const text = JSON.stringify(sanitized);
  assert.ok(!text.includes(FIXTURE_SECRET));
  assert.ok(!text.includes('f1e2d3c4b5a69788'), 'the secret-hash resource is dropped');
  assert.ok(!text.includes('public-read'), 'code blocks are dropped for every framework');
  assert.equal(sanitized[0].results.failed_checks[0].check_id, 'CKV_AWS_20');
  assert.equal(sanitized[0].results.failed_checks[0].resource, 'aws_s3_bucket.logs');
  assert.equal(sanitized[2].results.failed_checks[0].resource, '');
  assert.equal(sanitized[2].results.failed_checks[0].file_path, '/infra/vars.tf');
  const single = sanitizeToolRaw('checkov', raw[2]);
  assert.ok(!JSON.stringify(single.sanitized).includes(FIXTURE_SECRET));
});

test('gitleaks SARIF uploads lose snippets, fingerprints and messages', () => {
  const { sanitized } = sanitizeToolRaw('sarif', toolFixture('gitleaks.sarif'), { category: 'secrets' });
  const text = JSON.stringify(sanitized);
  for (const trace of SECRET_TRACES) assert.ok(!text.includes(trace), trace);
  assert.ok(!text.includes('0123456789abcdef0123456789abcdef01234567'));
  assert.equal(sanitized.runs[0].results[0].ruleId, 'generic-api-key');
});

test('other formats are stored unchanged', () => {
  const report = npmAuditReport();
  assert.deepEqual(sanitizeToolRaw('npm-audit', report), { sanitized: report, removedCount: 0 });
});

test('the secret masker redacts longest matches first and merges overlapping or adjacent spans', () => {
  assert.equal(secretMasker(['abcd', 'abcdefgh'])('abcdefgh!'), `${REDACTED}!`);
  assert.equal(secretMasker(['abcdef12', 'ef12ghij'])('xxabcdef12ghijyy'), `xx${REDACTED}yy`);
  assert.equal(secretMasker(['abcd1234', '5678wxyz'])('abcd12345678wxyz'), REDACTED);
  assert.equal(secretMasker(['abcd1234'])('abcd1234 and abcd1234'), `${REDACTED} and ${REDACTED}`);
  assert.equal(secretMasker(['abc'])('abc abc'), 'abc abc', 'values shorter than four characters are ignored');
  assert.equal(secretMasker([])('unchanged'), 'unchanged');
  assert.equal(secretMasker(['abcd'])(42), 42);
  const many = Array.from({ length: 2000 }, (_, index) => `zz${String(index).padStart(6, '0')}`);
  const text = `${'filler '.repeat(20_000)}zz001999`;
  assert.ok(secretMasker(many)(text).endsWith(REDACTED));
});

// ---------------------------------------------------------------------------
// Query parsing
// ---------------------------------------------------------------------------

test('pagination parsing applies defaults and bounds', () => {
  assert.deepEqual(parsePagination({}), { page: 1, pageSize: DEFAULT_ASSESSMENT_ITEM_PAGE_SIZE, skip: 0 });
  assert.deepEqual(parsePagination({ page: '3', pageSize: '20' }), { page: 3, pageSize: 20, skip: 40 });
  assert.deepEqual(parsePagination({ page: '' }, { defaultPageSize: 5 }), { page: 1, pageSize: 5, skip: 0 });
  assert.deepEqual(
    fieldsOf(() => parsePagination({ page: '0', pageSize: String(MAX_ASSESSMENT_PAGE_SIZE + 1) })),
    ['page', 'pageSize']
  );
  assert.deepEqual(
    fieldsOf(() => parsePagination({ page: ['1', '2'], pageSize: 'ten' })),
    ['page', 'pageSize']
  );
  assert.deepEqual(pageEnvelope(['a'], 0, { page: 1, pageSize: 20 }), {
    items: ['a'],
    page: 1,
    pageSize: 20,
    totalItems: 0,
    totalPages: 1,
  });
  assert.equal(pageEnvelope([], 41, { page: 1, pageSize: 20 }).totalPages, 3);
});

test('list, finding, requirement, job and report queries validate their filters', () => {
  assert.deepEqual(parseAssessmentListQuery({ status: 'failed' }).status, 'failed');
  assert.equal(parseAssessmentListQuery({}).pagination.pageSize, 20);
  assert.deepEqual(
    fieldsOf(() => parseAssessmentListQuery({ status: 'done' })),
    ['status']
  );

  assert.deepEqual(parseFindingQuery(5n, {}).where, { assessmentId: 5n, isCanonical: { not: false } });
  assert.deepEqual(
    parseFindingQuery(5n, {
      verdict: 'not_validated',
      sourceKind: 'tool_finding',
      findingClass: 'vulnerable_component',
      includeDuplicates: 'true',
    }).where,
    { assessmentId: 5n, validationVerdict: null, sourceKind: 'tool_finding', findingClass: 'vulnerable_component' }
  );
  assert.equal(parseFindingQuery(5n, { verdict: 'confirmed' }).where.validationVerdict, 'confirmed');
  assert.deepEqual(
    fieldsOf(() =>
      parseFindingQuery(5n, { verdict: 'maybe', sourceKind: 'x', findingClass: 'y', includeDuplicates: 'yes' })
    ),
    ['verdict', 'sourceKind', 'findingClass', 'includeDuplicates']
  );

  const requirements = parseRequirementQuery({ status: 'not_tested', reason: 'needs_human', chapter: 'V14' });
  assert.deepEqual(
    { status: requirements.status, reason: requirements.reason, chapter: requirements.chapter },
    { status: 'not_tested', reason: 'needs_human', chapter: 'V14' }
  );
  assert.deepEqual(
    fieldsOf(() => parseRequirementQuery({ status: 'unknown', reason: 'later', chapter: 'V1.2' })),
    ['status', 'reason', 'chapter']
  );

  assert.deepEqual(parseJobQuery(5n, { stage: 'validation', status: 'failed', kind: 'model' }).where, {
    assessmentId: 5n,
    stage: 'validation',
    status: 'failed',
    kind: 'model',
  });
  assert.deepEqual(
    fieldsOf(() => parseJobQuery(5n, { stage: 'completed', status: 'x', kind: 'y' })),
    ['stage', 'status', 'kind']
  );

  assert.equal(parseReportFormat({}), 'json');
  assert.equal(parseReportFormat({ format: 'markdown' }), 'markdown');
  assert.deepEqual(
    fieldsOf(() => parseReportFormat({ format: 'html' })),
    ['format']
  );
});

test('requirements sort in natural ASVS order and filter by status, reason and chapter', () => {
  const ids = ['V10.1.1', 'V1.10.1', 'V1.2.10', 'V1.2.9', 'V2.1.1', 'V1.2'];
  assert.deepEqual([...ids].sort(compareRequirementIds), ['V1.2', 'V1.2.9', 'V1.2.10', 'V1.10.1', 'V2.1.1', 'V10.1.1']);
  const rows = [
    { requirementId: 'V2.1.1', chapterId: 'V2', status: 'pass', reason: null },
    { requirementId: 'V1.10.1', chapterId: 'V1', status: 'not_tested', reason: 'needs_human' },
    { requirementId: 'V1.9.1', chapterId: 'V1', status: 'not_tested', reason: 'needs_runtime' },
  ];
  assert.deepEqual(
    filterAndSortRequirements(rows).map((row) => row.requirementId),
    ['V1.9.1', 'V1.10.1', 'V2.1.1']
  );
  assert.deepEqual(
    filterAndSortRequirements(rows, { status: 'not_tested', chapter: 'V1', reason: 'needs_human' }).map(
      (row) => row.requirementId
    ),
    ['V1.10.1']
  );
});

// ---------------------------------------------------------------------------
// Serialization and counts
// ---------------------------------------------------------------------------

test('serializers return string ids, camelCase fields and safe defaults', () => {
  const assessment = serializeAssessment(
    {
      id: 4n,
      name: 'Review',
      repoFull: 'example/app',
      commitSha: 'abc',
      status: 'running',
      stage: 'validation',
      scanIds: [1n, 2n],
      asvsLevel: 2,
      configuration: { stages: { ranking: false }, job_limit: 50, severity_ranker_id: 3, deployment_context: 'ctx' },
      report: null,
    },
    { counts: { findings: {} } }
  );
  assert.equal(assessment.id, '4');
  assert.deepEqual(assessment.scanIds, ['1', '2']);
  assert.equal(assessment.hasReport, false);
  assert.deepEqual(assessment.configuration, {
    stages: { dedupe: true, validation: true, ranking: false, requirements: true },
    jobLimit: 50,
    severityRankerId: '3',
    deploymentContext: 'ctx',
    codexAccessProgram: null,
    attackerModel: '',
    launch: null,
    refreshes: [],
  });
  assert.deepEqual(assessment.counts, { findings: {} });
  assert.equal(serializeAssessment({ id: 1n, report: {} }).hasReport, true);
  assert.deepEqual(configurationView(null), {
    stages: { dedupe: true, validation: true, ranking: true, requirements: true },
    jobLimit: DEFAULT_ASSESSMENT_JOB_LIMIT,
    severityRankerId: null,
    deploymentContext: '',
    codexAccessProgram: null,
    attackerModel: '',
    launch: null,
    refreshes: [],
  });
  assert.equal(configurationView({ codex_access_program: 'daybreak_blue' }).codexAccessProgram, 'daybreak_blue');

  const run = serializeToolRun({ id: 2n, assessmentId: 4n, toolName: 'npm', rawSha256: 'f'.repeat(64), raw: { x: 1 } });
  assert.equal(run.id, '2');
  assert.equal(run.assessmentId, '4');
  assert.ok(!('raw' in run), 'tool output is never returned');
  assert.deepEqual(run.summary, {});

  const finding = serializeFinding({
    id: 7n,
    assessmentId: 4n,
    sourceKind: 'scan_finding',
    sourceScanId: 1n,
    canonicalId: 6n,
    finding: { title: 't' },
    validation: 'bad',
    asvsRequirements: null,
  });
  assert.equal(finding.sourceScanId, '1');
  assert.equal(finding.canonicalId, '6');
  assert.equal(finding.sourceToolRunId, null);
  assert.equal(finding.validation, null);
  assert.deepEqual(finding.asvsRequirements, []);
  assert.equal(finding.dedupeDetails, null, 'findings de-duplicated before dedupe_details existed stay readable');
  const details = { version: 2, member_ids: [6, 7], related: [] };
  assert.deepEqual(serializeFinding({ id: 6n, assessmentId: 4n, dedupeDetails: details }).dedupeDetails, details);

  const requirement = serializeRequirement({
    requirementId: 'V1.2.4',
    status: 'not_tested',
    needsHuman: 1,
    findingIds: [5n],
    details: {
      needs_human_sources: ['verification_method'],
      model_status: 'pass',
      mapping_conflicts: [{ finding_id: 5, verdict: 'confirmed', cwe: 'CWE-94' }, 'bad'],
    },
    decidedBy: 'deterministic',
  });
  assert.equal(requirement.needsHuman, true);
  assert.equal(requirement.needsRuntime, false);
  assert.deepEqual(requirement.findingIds, ['5']);
  assert.deepEqual(requirement.needsHumanSources, ['verification_method']);
  assert.equal(requirement.modelStatus, 'pass');
  assert.deepEqual(requirement.mappingConflicts, [
    { findingId: '5', verdict: 'confirmed', cwe: 'CWE-94', mapping: null },
  ]);
  assert.equal(requirement.verificationMethodSource, null, 'rows stored before method_source stay readable');
  const reviewed = serializeRequirement({
    requirementId: 'V1.2.1',
    status: 'not_tested',
    reason: 'requires_review',
    verificationMethod: 'human',
    details: {
      method_source: 'engine',
      link_policy: 'asvs-5.0.0-cwe-links/1',
      mapping_conflicts: [{ finding_id: 3, verdict: 'confirmed', cwe: 'CWE-79', mapping: 'cwe' }],
    },
  });
  assert.equal(reviewed.reason, 'requires_review');
  assert.equal(reviewed.verificationMethodSource, 'engine');
  assert.equal(reviewed.linkPolicy, 'asvs-5.0.0-cwe-links/1');
  assert.equal(reviewed.mappingConflicts[0].mapping, 'cwe');
  assert.ok(NOT_TESTED_REASONS.includes('requires_review'));
  assert.deepEqual(serializeRequirement({ requirementId: 'V1.1.1', status: 'pass' }).mappingConflicts, []);

  const jobRow = { id: 3n, assessmentId: 4n, runTimeMs: 1200n, promptFilled: 'p', outputJson: { a: 1 } };
  const job = serializeJob(jobRow);
  assert.equal(job.runTimeMs, 1200);
  assert.ok(!('promptFilled' in job) && !('outputJson' in job));
  const detail = serializeJob(jobRow, { detail: true });
  assert.equal(detail.promptFilled, 'p');
  assert.deepEqual(detail.outputJson, { a: 1 });
});

test('assessment counts summarize findings, requirements and non-plan jobs per stage', () => {
  const counts = assessmentCounts({
    findingGroups: [
      { validationVerdict: 'confirmed', isCanonical: true, _count: { _all: 3 } },
      { validationVerdict: null, isCanonical: null, _count: { _all: 2 } },
      { validationVerdict: 'confirmed', isCanonical: false, _count: { _all: 4 } },
    ],
    requirementGroups: [
      { status: 'pass', _count: { _all: 10 } },
      { status: 'not_tested', _count: { _all: 5 } },
    ],
    jobGroups: [
      {
        stage: 'ranking',
        kind: 'model',
        status: 'completed',
        _count: { _all: 2 },
        _sum: { attempts: 2, runTimeMs: 10n },
      },
      { stage: 'validation', kind: 'plan', status: 'completed', _count: { _all: 1 }, _sum: { attempts: 0 } },
      {
        stage: 'validation',
        kind: 'model',
        status: 'failed',
        _count: { _all: 1 },
        _sum: { attempts: 3, runTimeMs: 5n },
      },
      { stage: 'validation', kind: 'deterministic', status: 'completed', _count: { _all: 4 }, _sum: {} },
    ],
  });
  assert.deepEqual(counts.findings, { total: 9, canonical: 5, byVerdict: { confirmed: 3, not_validated: 2 } });
  assert.deepEqual(counts.requirements, { total: 15, pass: 10, fail: 0, not_applicable: 0, not_tested: 5 });
  assert.deepEqual(counts.jobs, [
    {
      stage: 'validation',
      jobs: 5,
      modelJobs: 1,
      byStatus: { failed: 1, completed: 4 },
      attempts: 3,
      runTimeMs: 5,
    },
    { stage: 'ranking', jobs: 2, modelJobs: 2, byStatus: { completed: 2 }, attempts: 2, runTimeMs: 10 },
  ]);
  assert.deepEqual(assessmentCounts().jobs, []);
});

// ---------------------------------------------------------------------------
// Route helpers with a fake transaction client
// ---------------------------------------------------------------------------

function memberScan(id) {
  return { id: BigInt(id), status: 'completed', repoFull: 'example/app', commitSha: 'c'.repeat(40) };
}

test('createAssessment checks scans, the ranker and model availability before inserting', async () => {
  const input = validateAssessmentCreate({ name: 'Review', scanIds: [2, 1], autoStart: false, ...MODEL_FIELDS });
  const checked = [];
  const tx = fakeTx({ scans: [memberScan(1), memberScan(2)] });
  const row = await createAssessment(tx, input, {
    assertAvailable: async (selection, { getCatalog }) => {
      checked.push(selection);
      await getCatalog('openrouter');
    },
  });
  assert.deepEqual(checked, [input.selection]);
  assert.equal(callsNamed(tx, 'modelCatalog.findUnique').length, 1);
  assert.equal(row.id, 41n);
  assert.equal(row.status, 'stopped');
  assert.equal(row.stage, 'collect');
  assert.equal(row.repoFull, 'example/app');
  assert.equal(row.commitSha, 'c'.repeat(40));
  assert.deepEqual(row.scanIds, [1n, 2n]);
  assert.equal(row.harness, 'codex');
  assert.deepEqual(row.configuration, input.configuration);
});

test('createAssessment rejects a missing ranker and an unavailable model without inserting', async () => {
  const withRanker = validateAssessmentCreate({ name: 'R', scanIds: [1], severityRankerId: 8, ...MODEL_FIELDS });
  const tx = fakeTx({ scans: [memberScan(1)], ranker: null });
  await assert.rejects(createAssessment(tx, withRanker, { assertAvailable: async () => {} }), (error) => {
    assert.ok(error instanceof ValidationError);
    assert.equal(error.errors[0].field, 'severityRankerId');
    return true;
  });
  assert.equal(callsNamed(tx, 'securityAssessment.create').length, 0);

  const plain = validateAssessmentCreate({ name: 'R', scanIds: [1], ...MODEL_FIELDS });
  const unavailable = fakeTx({ scans: [memberScan(1)] });
  await assert.rejects(
    createAssessment(unavailable, plain, {
      assertAvailable: async () => {
        throw new ValidationError([{ field: 'model_provider', message: 'not configured' }]);
      },
    }),
    ValidationError
  );
  assert.equal(callsNamed(unavailable, 'securityAssessment.create').length, 0);

  const missingScan = fakeTx({ scans: [] });
  await assert.rejects(
    createAssessment(missingScan, plain, { assertAvailable: async () => {} }),
    validationMatching(/not found/)
  );
});

const CODEX_CATALOG = Object.freeze({
  provider: 'codex',
  models: [
    { id: 'gpt-6-sol', label: 'GPT-6-Sol', thinkingEfforts: ['high'], accessPrograms: ['standard', 'daybreak_blue'] },
    { id: 'gpt-6.2-astra', label: 'GPT-6.2-Astra', thinkingEfforts: ['high'], accessPrograms: ['standard'] },
  ],
  defaultModel: 'gpt-6-sol',
  fetchedAt: new Date(),
  lastError: null,
});

function codexTx() {
  const tx = fakeTx({ scans: [memberScan(1)] });
  tx.modelCatalog.findUnique = async ({ where }) => (where.provider === 'codex' ? CODEX_CATALOG : null);
  return tx;
}

test('assessments take a Codex access program with the same rules as scans', async () => {
  const codex = { model: 'gpt-6-sol', modelProvider: 'codex', harness: 'codex', thinkingEffort: 'high' };
  const input = validateAssessmentCreate({ name: 'A', scanIds: [1], codexAccessProgram: 'Daybreak_Blue', ...codex });
  assert.equal(input.codexAccessProgram, 'daybreak_blue');
  assert.equal(input.configuration.codex_access_program, 'daybreak_blue');
  const snake = validateAssessmentCreate({ name: 'A', scanIds: [1], codex_access_program: 'default', ...codex });
  assert.equal(snake.codexAccessProgram, null);
  assert.ok(!('codex_access_program' in snake.configuration), 'the provider default stores nothing');
  assert.deepEqual(
    fieldsOf(() => validateAssessmentCreate({ name: 'A', scanIds: [1], codexAccessProgram: 'blue', ...codex })),
    ['codexAccessProgram']
  );
  assert.deepEqual(
    fieldsOf(() => validateAssessmentCreate({ name: 'A', scanIds: [1], codexAccessProgram: 7, ...codex })),
    ['codexAccessProgram']
  );

  const created = await createAssessment(codexTx(), input, { assertAvailable: async () => {} });
  assert.equal(created.configuration.codex_access_program, 'daybreak_blue');

  const astra = validateAssessmentCreate({
    name: 'A',
    scanIds: [1],
    codexAccessProgram: 'daybreak_blue',
    ...codex,
    model: 'gpt-6.2-astra',
  });
  const notListed = codexTx();
  await assert.rejects(
    createAssessment(notListed, astra, { assertAvailable: async () => {} }),
    validationMatching(/not available for model "gpt-6.2-astra"/)
  );
  assert.equal(callsNamed(notListed, 'securityAssessment.create').length, 0);

  const otherProvider = validateAssessmentCreate({
    name: 'A',
    scanIds: [1],
    codexAccessProgram: 'daybreak_blue',
    ...MODEL_FIELDS,
  });
  await assert.rejects(
    createAssessment(codexTx(), otherProvider, { assertAvailable: async () => {} }),
    validationMatching(/only be used with the Codex provider and harness/)
  );

  const noCatalog = fakeTx({ scans: [memberScan(1)] });
  await assert.rejects(
    createAssessment(noCatalog, input, { assertAvailable: async () => {} }),
    validationMatching(/catalog is not available/)
  );
});

test('changeAssessmentStatus locks the row, enforces transitions and requeues failed jobs on retry', async () => {
  const missing = fakeTx();
  assert.deepEqual(await changeAssessmentStatus(missing, 1n, 'stopped'), { kind: 'not-found' });
  assert.equal(callsNamed(missing, '$queryRaw').length, 1, 'the row is locked first');

  const completed = fakeTx({ assessment: { id: 1n, status: 'completed', stage: 'completed' } });
  const conflict = await changeAssessmentStatus(completed, 1n, 'pending');
  assert.equal(conflict.kind, 'conflict');
  assert.match(conflict.error, /completed assessment to pending/);
  assert.equal(callsNamed(completed, 'securityAssessment.update').length, 0);

  const same = fakeTx({ assessment: { id: 1n, status: 'stopped', stage: 'collect' } });
  assert.equal((await changeAssessmentStatus(same, 1n, 'stopped')).kind, 'ok');
  assert.equal(callsNamed(same, 'securityAssessment.update').length, 0);

  const failed = fakeTx({ assessment: { id: 1n, status: 'failed', stage: 'validation', error: 'boom' } });
  const retried = await changeAssessmentStatus(failed, 1n, 'pending');
  assert.equal(retried.kind, 'ok');
  assert.equal(retried.assessment.status, 'pending');
  assert.equal(retried.assessment.error, null);
  const [[, reset]] = callsNamed(failed, 'assessmentJob.updateMany');
  assert.deepEqual(reset.where, {
    assessmentId: 1n,
    stage: 'validation',
    status: 'failed',
    kind: { not: 'plan' },
    OR: [{ error: null }, { NOT: { error: { contains: 'Diagnostic: cyber_safety_blocked' } } }],
  });
  assert.equal(reset.data.status, 'pending');
  assert.equal(reset.data.error, null);

  // Resuming a stopped (for example paused for an account) assessment makes deferred jobs due now.
  const paused = fakeTx({ assessment: { id: 1n, status: 'stopped', stage: 'validation', error: 'Paused: ...' } });
  assert.equal((await changeAssessmentStatus(paused, 1n, 'pending')).assessment.status, 'pending');
  const [[, due]] = callsNamed(paused, 'assessmentJob.updateMany');
  assert.equal(due.where.status, 'pending');
  assert.ok(due.where.availableAt.gt instanceof Date);
  assert.ok(due.data.availableAt instanceof Date);

  const running = fakeTx({ assessment: { id: 1n, status: 'running', stage: 'ranking' } });
  const stopped = await changeAssessmentStatus(running, 1n, 'stopped');
  assert.equal(stopped.assessment.status, 'stopped');
  assert.equal(callsNamed(running, 'assessmentJob.updateMany').length, 0);
  assert.ok(!('error' in callsNamed(running, 'securityAssessment.update')[0][1].data));
});

test('a retry during a refresh round requeues only the failed jobs of that round', async () => {
  const configuration = {
    refreshes: [
      { round: 1, state: 'completed' },
      { round: 2, state: 'requested' },
    ],
  };
  const failed = fakeTx({
    assessment: { id: 1n, status: 'failed', stage: 'validation', error: 'boom', configuration },
  });
  assert.equal((await changeAssessmentStatus(failed, 1n, 'pending')).kind, 'ok');
  const [[, reset]] = callsNamed(failed, 'assessmentJob.updateMany');
  assert.deepEqual(reset.where.target, { path: ['refresh'], equals: 2 });
  assert.equal(reset.where.status, 'failed');
  assert.ok(reset.where.OR, 'cyber-safety blocked jobs still stay failed');

  // Outside a round (every round completed) the retry is not limited to a round.
  const done = fakeTx({
    assessment: {
      id: 1n,
      status: 'failed',
      stage: 'validation',
      error: 'boom',
      configuration: { refreshes: [{ round: 1, state: 'completed' }] },
    },
  });
  await changeAssessmentStatus(done, 1n, 'pending');
  assert.ok(!('target' in callsNamed(done, 'assessmentJob.updateMany')[0][1].where));
});

function toolInput(content = [{ RuleID: 'r', File: 'a.env', Secret: PLACEHOLDER_SECRET }]) {
  return validateToolRunInput({ toolName: 'gitleaks', format: 'gitleaks', content });
}

test('addToolRun stores sanitized output only before collection starts', async () => {
  const ready = fakeTx({ assessment: { id: 1n, status: 'stopped', stage: 'collect' } });
  const result = await addToolRun(ready, 1n, toolInput());
  assert.equal(result.kind, 'ok');
  const [[, created]] = callsNamed(ready, 'assessmentToolRun.create');
  assert.deepEqual(created.data.raw, [{ RuleID: 'r', File: 'a.env' }]);
  assert.deepEqual(created.data.summary, { secret_fields_removed_at_upload: true });
  assert.equal(created.data.status, 'pending');
  assert.equal(created.data.category, 'secrets');
  assert.ok(!('raw' in created.select), 'the stored output is not read back');
  assert.ok(
    !JSON.stringify(created.data, (key, value) => (typeof value === 'bigint' ? String(value) : value)).includes(
      PLACEHOLDER_SECRET
    )
  );

  const started = fakeTx({ assessment: { id: 1n, status: 'stopped', stage: 'collect' }, jobCount: 1 });
  assert.equal((await addToolRun(started, 1n, toolInput())).kind, 'conflict');
  const running = fakeTx({ assessment: { id: 1n, status: 'running', stage: 'collect' } });
  assert.equal((await addToolRun(running, 1n, toolInput())).kind, 'conflict');
  const completed = fakeTx({ assessment: { id: 1n, status: 'completed', stage: 'completed' } });
  assert.equal((await addToolRun(completed, 1n, toolInput())).kind, 'conflict');
  assert.deepEqual(await addToolRun(fakeTx(), 1n, toolInput()), { kind: 'not-found' });
});

test('addToolRun replaces database errors so tool output never reaches the logs', async () => {
  const tx = fakeTx({
    assessment: { id: 1n, status: 'pending', stage: 'collect' },
    toolRunCreate: async ({ data }) => {
      throw new Error(`insert failed for ${JSON.stringify(data.raw)} ${PLACEHOLDER_SECRET}`);
    },
  });
  await assert.rejects(addToolRun(tx, 1n, toolInput()), (error) => {
    assert.equal(error.message, 'Storing the tool run failed.');
    assert.ok(!String(error.stack).includes(PLACEHOLDER_SECRET));
    return true;
  });
});

test('deleteAssessment allows only finished or stopped assessments without running jobs', async () => {
  assert.deepEqual(await deleteAssessment(fakeTx(), 1n), { kind: 'not-found' });
  const running = fakeTx({ assessment: { id: 1n, status: 'running' } });
  assert.equal((await deleteAssessment(running, 1n)).kind, 'conflict');
  const busy = fakeTx({ assessment: { id: 1n, status: 'stopped' }, jobCount: 1 });
  assert.match((await deleteAssessment(busy, 1n)).error, /running assessment job/);
  assert.equal(callsNamed(busy, 'securityAssessment.delete').length, 0);
  const done = fakeTx({ assessment: { id: 1n, status: 'completed' } });
  assert.deepEqual(await deleteAssessment(done, 1n), { kind: 'ok' });
  assert.deepEqual(callsNamed(done, 'securityAssessment.delete')[0][1], { where: { id: 1n } });
});

// ---------------------------------------------------------------------------
// HTTP routes with a stubbed Prisma client
// ---------------------------------------------------------------------------

test('POST /api/assessments returns 422 with field errors and touches no data', async (t) => {
  stub(t, prisma, '$transaction', async () => assert.fail('no transaction for an invalid request'));
  const response = await withServer((base) =>
    fetch(`${base}/api/assessments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: '', scanIds: [] }),
    })
  );
  assert.equal(response.status, 422);
  const body = await response.json();
  assert.equal(body.error, 'Validation failed.');
  assert.ok(body.errors.some((error) => error.field === 'scanIds'));
});

test('assessment routes reject malformed ids and report missing assessments', async (t) => {
  stub(t, prisma.securityAssessment, 'findUnique', async () => null);
  stub(t, prisma.assessmentJob, 'findFirst', async () => null);
  await withServer(async (base) => {
    for (const path of ['/api/assessments/abc', '/api/assessments/0/findings', '/api/assessments/1/jobs/x']) {
      const response = await fetch(`${base}${path}`);
      assert.equal(response.status, 400, path);
      assert.deepEqual(await response.json(), { error: 'Invalid id.' });
    }
    for (const path of [
      '/api/assessments/1',
      '/api/assessments/1/findings',
      '/api/assessments/1/requirements',
      '/api/assessments/1/jobs',
      '/api/assessments/1/tool-runs',
      '/api/assessments/1/audit-events',
      '/api/assessments/1/report',
    ]) {
      const response = await fetch(`${base}${path}`);
      assert.equal(response.status, 404, path);
      assert.deepEqual(await response.json(), { error: 'Assessment not found.' });
    }
    const job = await fetch(`${base}/api/assessments/1/jobs/2`);
    assert.equal(job.status, 404);
  });
});

test('PATCH /api/assessments/:id returns 409 for a disallowed transition and 200 otherwise', async (t) => {
  let status = 'completed';
  const tx = {
    $queryRaw: async () => [],
    securityAssessment: {
      findUnique: async () => ({ id: 3n, name: 'R', status, stage: 'completed', scanIds: [1n], report: { a: 1 } }),
      update: async ({ data }) => ({ id: 3n, name: 'R', stage: 'collect', scanIds: [1n], report: null, ...data }),
    },
    assessmentJob: { updateMany: async () => ({ count: 0 }) },
  };
  stub(t, prisma, '$transaction', async (fn) => fn(tx));
  await withServer(async (base) => {
    const patch = (body) =>
      fetch(`${base}/api/assessments/3`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
    const conflict = await patch({ status: 'pending' });
    assert.equal(conflict.status, 409);
    assert.match((await conflict.json()).error, /Cannot change a completed assessment/);

    const invalid = await patch({ status: 'pending', name: 'x' });
    assert.equal(invalid.status, 422);

    status = 'stopped';
    const ok = await patch({ status: 'pending' });
    assert.equal(ok.status, 200);
    const body = await ok.json();
    assert.equal(body.id, '3');
    assert.equal(body.status, 'pending');
    assert.equal(body.hasReport, false);
  });
});

test('tool-run uploads above the content cap get 413 while larger-than-global bodies within the cap are accepted', async (t) => {
  stub(t, prisma, '$transaction', async (fn) =>
    fn(fakeTx({ assessment: { id: 1n, status: 'stopped', stage: 'collect' } }))
  );
  await withServer(async (base) => {
    const upload = (body) =>
      fetch(`${base}/api/assessments/1/tool-runs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: typeof body === 'string' ? body : JSON.stringify(body),
      });

    const tooLarge = await upload({
      toolName: 'gitleaks',
      format: 'gitleaks',
      content: `[${' '.repeat(MAX_TOOL_CONTENT_BYTES)}]`,
    });
    assert.equal(tooLarge.status, 413);
    assert.match((await tooLarge.json()).error, /at most 10485760 bytes/);

    // 9 MiB of content is above the global 8 MB JSON limit but within the tool-output cap.
    const nineMiB = `[${' '.repeat(9 * 1024 * 1024)}]`;
    const accepted = await upload({ toolName: 'gitleaks', format: 'gitleaks', content: nineMiB });
    assert.equal(accepted.status, 201);
    const run = await accepted.json();
    assert.equal(run.id, '9');
    assert.equal(run.rawBytes, Buffer.byteLength(nineMiB));
    assert.equal(run.rawSha256, sha256(nineMiB));

    const malformed = await upload('{"toolName": ');
    assert.equal(malformed.status, 400);
    assert.deepEqual(await malformed.json(), { error: 'Malformed JSON body.' });

    const invalidJson = await upload({ toolName: 'gitleaks', format: 'gitleaks', content: `[${PLACEHOLDER_SECRET}` });
    assert.equal(invalidJson.status, 422);
    assert.ok(!(await invalidJson.text()).includes(PLACEHOLDER_SECRET));
  });
});

test('tool-run uploads return 409 once the assessment has jobs', async (t) => {
  stub(t, prisma, '$transaction', async (fn) =>
    fn(fakeTx({ assessment: { id: 1n, status: 'pending', stage: 'collect' }, jobCount: 3 }))
  );
  const response = await withServer((base) =>
    fetch(`${base}/api/assessments/1/tool-runs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ toolName: 'npm', format: 'npm-audit', content: npmAuditReport() }),
    })
  );
  assert.equal(response.status, 409);
  assert.match((await response.json()).error, /before the assessment starts collecting/);
});

test('GET /api/assessments/:id/report returns 409 until the report exists and serves markdown as text', async (t) => {
  let row = { report: null, reportMarkdown: null, status: 'running' };
  stub(t, prisma.securityAssessment, 'findUnique', async ({ select }) => {
    assert.ok(!(select.report && select.reportMarkdown), 'only the requested format is loaded');
    return row;
  });
  await withServer(async (base) => {
    const pending = await fetch(`${base}/api/assessments/2/report`);
    assert.equal(pending.status, 409);
    assert.match((await pending.json()).error, /not available yet \(assessment is running\)/);

    row = { report: { report_version: 1 }, reportMarkdown: '# Security assessment\n', status: 'completed' };
    const json = await fetch(`${base}/api/assessments/2/report`);
    assert.equal(json.status, 200);
    assert.deepEqual(await json.json(), { report_version: 1 });

    const markdown = await fetch(`${base}/api/assessments/2/report?format=markdown`);
    assert.equal(markdown.status, 200);
    assert.match(markdown.headers.get('content-type'), /^text\/markdown/);
    assert.equal(await markdown.text(), '# Security assessment\n');

    const invalid = await fetch(`${base}/api/assessments/2/report?format=pdf`);
    assert.equal(invalid.status, 422);
  });
});

test('GET /api/assessments lists a page with report flags and GET /:id adds counts and tool runs', async (t) => {
  const row = {
    id: 5n,
    name: 'Review',
    repoFull: 'example/app',
    commitSha: 'abc',
    status: 'completed',
    stage: 'completed',
    scanIds: [1n],
    asvsLevel: 2,
    configuration: {},
  };
  stub(t, prisma.securityAssessment, 'count', async () => 1);
  stub(t, prisma.securityAssessment, 'findMany', async (options) => (options.where?.NOT ? [{ id: 5n }] : [row]));
  stub(t, prisma.securityAssessment, 'findUnique', async () => row);
  stub(t, prisma.assessmentFinding, 'groupBy', async () => [
    { validationVerdict: 'confirmed', isCanonical: true, _count: { _all: 2 } },
  ]);
  stub(t, prisma.assessmentRequirement, 'groupBy', async () => [{ status: 'fail', _count: { _all: 1 } }]);
  stub(t, prisma.assessmentJob, 'groupBy', async () => []);
  stub(t, prisma.assessmentToolRun, 'findMany', async () => [
    { id: 8n, assessmentId: 5n, toolName: 'npm', inputFormat: 'npm-audit', category: 'sca', status: 'imported' },
  ]);
  await withServer(async (base) => {
    const list = await (await fetch(`${base}/api/assessments?status=completed`)).json();
    assert.equal(list.totalItems, 1);
    assert.equal(list.items[0].id, '5');
    assert.equal(list.items[0].hasReport, true);

    const invalid = await fetch(`${base}/api/assessments?pageSize=500`);
    assert.equal(invalid.status, 422);

    const detail = await (await fetch(`${base}/api/assessments/5`)).json();
    assert.equal(detail.hasReport, true);
    assert.deepEqual(detail.counts.findings, { total: 2, canonical: 2, byVerdict: { confirmed: 2 } });
    assert.equal(detail.counts.requirements.fail, 1);
    assert.equal(detail.toolRuns[0].id, '8');
  });
});

test('requirement and job listings paginate; job details include the prompt and output', async (t) => {
  stub(t, prisma.securityAssessment, 'findUnique', async () => ({ id: 5n }));
  stub(t, prisma.assessmentRequirement, 'findMany', async () => [
    { requirementId: 'V1.10.1', chapterId: 'V1', status: 'pass', decidedBy: 'model' },
    { requirementId: 'V1.2.1', chapterId: 'V1', status: 'fail', decidedBy: 'deterministic' },
    { requirementId: 'V1.9.1', chapterId: 'V1', status: 'pass', decidedBy: 'model' },
  ]);
  let jobQuery;
  stub(t, prisma.assessmentJob, 'count', async () => 1);
  stub(t, prisma.assessmentJob, 'findMany', async (options) => {
    jobQuery = options;
    return [{ id: 4n, assessmentId: 5n, stage: 'validation', status: 'completed' }];
  });
  stub(t, prisma.assessmentJob, 'findFirst', async ({ where }) => {
    assert.deepEqual(where, { id: 4n, assessmentId: 5n });
    return { id: 4n, assessmentId: 5n, promptFilled: 'prompt', outputJson: { verdict: 'confirmed' } };
  });
  await withServer(async (base) => {
    const requirements = await (await fetch(`${base}/api/assessments/5/requirements?pageSize=2&page=1`)).json();
    assert.deepEqual(
      requirements.items.map((item) => item.requirementId),
      ['V1.2.1', 'V1.9.1']
    );
    assert.equal(requirements.totalItems, 3);
    assert.equal(requirements.totalPages, 2);
    const passing = await (await fetch(`${base}/api/assessments/5/requirements?status=pass&page=2&pageSize=1`)).json();
    assert.deepEqual(
      passing.items.map((item) => item.requirementId),
      ['V1.10.1']
    );

    const jobs = await (await fetch(`${base}/api/assessments/5/jobs?stage=validation`)).json();
    assert.equal(jobs.items[0].id, '4');
    assert.ok(!jobQuery.select.promptFilled && !jobQuery.select.outputJson, 'lists leave out prompts and outputs');
    assert.deepEqual(jobQuery.where, { assessmentId: 5n, stage: 'validation' });

    const detail = await (await fetch(`${base}/api/assessments/5/jobs/4`)).json();
    assert.equal(detail.promptFilled, 'prompt');
    assert.deepEqual(detail.outputJson, { verdict: 'confirmed' });
  });
});

test('GET /api/assessments/:id/audit-events leaves verification jobs out unless asked for', async (t) => {
  const calls = [];
  stub(t, prisma.securityAssessment, 'findUnique', async () => ({ id: 1n }));
  stub(t, prisma.jobAuditEvent, 'findMany', async (args) => {
    calls.push(args.where);
    return [];
  });
  await withServer(async (base) => {
    assert.equal((await fetch(`${base}/api/assessments/1/audit-events`)).status, 200);
    assert.equal((await fetch(`${base}/api/assessments/1/audit-events?jobKind=assessment_verification`)).status, 200);
  });
  assert.deepEqual(calls[0].jobKind, { not: 'assessment_verification' });
  assert.equal(calls[1].jobKind, 'assessment_verification');
});
