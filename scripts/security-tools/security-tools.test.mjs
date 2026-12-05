// Tests for the deterministic security-tool helpers:
//   node --test scripts/security-tools/security-tools.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  ScaInputError,
  buildScaConfig,
  detectScaFormat,
  lockfileVersion,
  main as scaMain,
  normalizeCwe,
  npmAdvisoryId,
  osvAffectedRanges,
} from './sca-to-scan-config.mjs';
import {
  ImportUsageError,
  main as importMain,
  manifestEntries,
  normalizeApiUrl,
  parseArgs as parseImportArgs,
  uploadEntries,
} from './import-tool-results.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name) => readFileSync(path.join(here, 'fixtures', name), 'utf8');
const sha256 = (content) => createHash('sha256').update(content).digest('hex');
const GENERATED_AT = '2026-01-02T03:04:05.000Z';
// Placeholder, low-entropy stand-in for a secret value.
const PLACEHOLDER_SECRET = 'xxxx-xxxx-xxxx-xxxx';

function tempDir(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'okritt-security-tools-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function captured() {
  const lines = [];
  return { lines, write: (text) => lines.push(text), log: (line) => lines.push(line), text: () => lines.join('\n') };
}

// ---------------------------------------------------------------------------
// sca-to-scan-config
// ---------------------------------------------------------------------------

test('npm audit becomes one component per package with advisories from its own via entries', () => {
  const config = buildScaConfig({ inputText: fixture('npm-audit.json'), generatedAt: GENERATED_AT });
  const { sca, source } = config.deterministic_tools;
  assert.deepEqual(
    sca.map((component) => [component.package, component.version, component.version_kind, component.direct]),
    [
      ['example-parser', '<1.2.6', 'affected_range', false],
      ['example-template', '>=2.0.0 <3.0.1', 'affected_range', true],
    ],
    'example-cli is only vulnerable through example-parser, so it has no entry of its own'
  );
  const [parser, template] = sca;
  assert.deepEqual(parser.advisories, [
    {
      id: 'GHSA-2c3x-4f5g-6h7j',
      aliases: ['npm-advisory-1001'],
      severity: 'high',
      summary: 'Prototype pollution in example-parser',
      affected_ranges: ['<1.2.6'],
      cwe: ['CWE-1321'],
      fixed_versions: [],
      references: ['https://github.com/advisories/GHSA-2c3x-4f5g-6h7j'],
    },
  ]);
  assert.deepEqual(
    template.advisories.map((advisory) => [advisory.id, advisory.severity, advisory.cwe, advisory.fixed_versions]),
    [
      ['GHSA-9wpq-8vmr-cfgh', 'critical', ['CWE-94', 'CWE-1336'], ['3.0.1']],
      ['npm-advisory-1003', 'moderate', [], ['3.0.1']],
    ],
    'the repeated advisory is listed once and an advisory without a URL keeps its npm source id'
  );
  assert.deepEqual(source, {
    tool: 'npm audit',
    input_format: 'npm-audit',
    tool_version: null,
    generated_at: GENERATED_AT,
    input_sha256: sha256(fixture('npm-audit.json')),
  });
});

test('a lockfile resolves npm audit nodes to installed versions and is hashed', () => {
  const lockfileText = fixture('lockfile-v3.json');
  const config = buildScaConfig({
    inputText: fixture('npm-audit.json'),
    lockfileText,
    toolVersion: '10.8.2',
    generatedAt: GENERATED_AT,
  });
  const { sca, source } = config.deterministic_tools;
  assert.deepEqual(
    sca.map((component) => [component.package, component.version, component.version_kind]),
    [
      ['example-parser', '1.1.4', 'installed'],
      ['example-parser', '1.2.0', 'installed'],
      ['example-template', '2.4.1', 'installed'],
    ]
  );
  assert.equal(source.lockfile_sha256, sha256(lockfileText));
  assert.equal(source.tool_version, '10.8.2');
});

test('lockfile versions resolve for lockfile v2/v3 package maps and nested v1 dependencies', () => {
  const v3 = JSON.parse(fixture('lockfile-v3.json'));
  assert.equal(lockfileVersion(v3, 'node_modules/example-cli/node_modules/example-parser'), '1.1.4');
  assert.equal(lockfileVersion(v3, 'node_modules/missing'), '');
  const v1 = {
    lockfileVersion: 1,
    dependencies: {
      'example-cli': { version: '2.1.0', dependencies: { '@scope/example-parser': { version: '1.1.4' } } },
    },
  };
  assert.equal(lockfileVersion(v1, 'node_modules/example-cli/node_modules/@scope/example-parser'), '1.1.4');
  assert.equal(lockfileVersion(v1, 'node_modules/example-cli'), '2.1.0');
  assert.equal(lockfileVersion(v1, 'node_modules/other'), '');
  assert.equal(lockfileVersion(null, 'node_modules/example-cli'), '');
});

test('OSV-Scanner groups become one advisory per package with the GHSA id first', () => {
  const config = buildScaConfig({
    inputText: fixture('osv-scanner.json'),
    generatedAt: GENERATED_AT,
    root: '/work/checkout',
  });
  const { sca, source } = config.deterministic_tools;
  assert.deepEqual(
    sca.map((component) => [component.ecosystem, component.package, component.version, component.manifests]),
    [
      ['PyPI', 'example-yaml', '5.3', ['api/requirements.txt']],
      ['npm', 'example-parser', '1.2.0', ['web/package-lock.json']],
    ],
    'packages without vulnerabilities are left out'
  );
  assert.deepEqual(sca[1].advisories, [
    {
      id: 'GHSA-2c3x-4f5g-6h7j',
      aliases: ['CVE-2099-0001'],
      severity: 'high',
      summary: 'Prototype pollution',
      affected_ranges: ['>=0 <1.2.6'],
      cwe: ['CWE-1321'],
      fixed_versions: ['1.2.6'],
      references: [],
    },
  ]);
  const [yaml] = sca[0].advisories;
  assert.equal(
    yaml.summary,
    'Unsafe loading of untrusted documents.',
    'the first details line stands in for a summary'
  );
  assert.deepEqual(yaml.affected_ranges, ['>=0 <=5.3']);
  assert.deepEqual(yaml.cwe, ['CWE-502']);
  assert.equal(yaml.severity, 'unknown');
  assert.equal(source.tool, 'osv-scanner');
  assert.ok(!('lockfile_sha256' in source));

  const withoutRoot = buildScaConfig({ inputText: fixture('osv-scanner.json'), generatedAt: GENERATED_AT });
  assert.deepEqual(withoutRoot.deterministic_tools.sca[1].manifests, ['package-lock.json'], 'no absolute paths');
});

test('OSV affected ranges ignore other packages and use last_affected without a fix', () => {
  const vulnerability = {
    affected: [
      { package: { name: 'other' }, ranges: [{ events: [{ introduced: '1.0' }, { fixed: '2.0' }] }] },
      { package: { name: 'pkg' }, ranges: [{ events: [{ introduced: '1.0' }, { last_affected: '1.4' }] }] },
    ],
  };
  assert.deepEqual(osvAffectedRanges(vulnerability, 'pkg'), ['>=1.0 <=1.4']);
  assert.deepEqual(osvAffectedRanges({}, 'pkg'), []);
});

test('conversion is deterministic and independent of the order of the input', () => {
  const report = JSON.parse(fixture('npm-audit.json'));
  const reversed = {
    ...report,
    vulnerabilities: Object.fromEntries(Object.entries(report.vulnerabilities).reverse()),
  };
  for (const vulnerability of Object.values(reversed.vulnerabilities))
    vulnerability.via = [...vulnerability.via].reverse();
  const first = buildScaConfig({ inputText: JSON.stringify(report), generatedAt: GENERATED_AT });
  const again = buildScaConfig({ inputText: JSON.stringify(report), generatedAt: GENERATED_AT });
  const shuffled = buildScaConfig({ inputText: JSON.stringify(reversed), generatedAt: GENERATED_AT });
  assert.equal(JSON.stringify(first), JSON.stringify(again));
  assert.deepEqual(shuffled.deterministic_tools.sca, first.deterministic_tools.sca);
});

test('input detection, CWE normalization and advisory ids', () => {
  assert.equal(detectScaFormat({ auditReportVersion: 2, vulnerabilities: {} }), 'npm-audit');
  assert.equal(detectScaFormat({ results: [] }), 'osv-scanner');
  assert.throws(() => detectScaFormat({ advisories: {} }), /auditReportVersion 2/);
  assert.throws(() => detectScaFormat([]), ScaInputError);
  assert.throws(() => buildScaConfig({ inputText: '{}', format: 'trivy' }), ScaInputError);
  assert.throws(() => buildScaConfig({ inputText: '{"results": []}', lockfileText: '[]' }), /package-lock/);
  assert.throws(() => buildScaConfig({ inputText: '{"results": []}', generatedAt: 'yesterday' }), /ISO 8601/);

  assert.equal(normalizeCwe('CWE-79'), 'CWE-79');
  assert.equal(normalizeCwe('cwe_0079'), 'CWE-79');
  assert.equal(normalizeCwe(79), 'CWE-79');
  for (const bad of ['CWE-0', 'NVD-CWE-Other', 'CWE-noinfo', '', null]) assert.equal(normalizeCwe(bad), null);

  assert.equal(npmAdvisoryId({ url: 'https://example.invalid/GHSA-2C3X-4F5G-6H7J' }), 'GHSA-2c3x-4f5g-6h7j');
  assert.equal(npmAdvisoryId({ url: '', source: 1003 }), 'npm-advisory-1003');
  assert.equal(npmAdvisoryId({}), 'unknown-advisory');
});

test('the converter command writes the configuration and never echoes file contents', (t) => {
  const dir = tempDir(t);
  const output = path.join(dir, 'sca.json');
  const out = captured();
  const err = captured();
  const code = scaMain(
    [
      path.join(here, 'fixtures', 'npm-audit.json'),
      '--lockfile',
      path.join(here, 'fixtures', 'lockfile-v3.json'),
      '--generated-at',
      '2026-01-02T03:04:05Z',
      '--output',
      output,
    ],
    { stdout: out, stderr: err }
  );
  assert.equal(code, 0, err.text());
  const written = JSON.parse(readFileSync(output, 'utf8'));
  assert.equal(written.deterministic_tools.source.generated_at, GENERATED_AT);
  assert.equal(written.deterministic_tools.sca.length, 3);

  const invalid = path.join(dir, 'invalid.json');
  writeFileSync(invalid, `{"token": "${PLACEHOLDER_SECRET}"`);
  const failure = captured();
  assert.equal(scaMain([invalid], { stdout: captured(), stderr: failure }), 2);
  assert.match(failure.text(), /not valid JSON/);
  assert.ok(!failure.text().includes(PLACEHOLDER_SECRET));

  const usage = captured();
  assert.equal(scaMain(['--format'], { stdout: captured(), stderr: usage }), 2);
  assert.match(usage.text(), /--format needs a value/);
  assert.equal(scaMain([path.join(dir, 'missing.json')], { stdout: captured(), stderr: captured() }), 2);
});

// ---------------------------------------------------------------------------
// import-tool-results
// ---------------------------------------------------------------------------

function writeOutputs(dir, { tamper = false } = {}) {
  const audit = fixture('npm-audit.json');
  const leaks = '[]\n';
  writeFileSync(path.join(dir, 'npm-audit.json'), audit);
  writeFileSync(path.join(dir, 'gitleaks.json'), leaks);
  const manifest = {
    manifest_version: 1,
    target_name: 'checkout',
    tools: [
      {
        tool: 'npm-audit',
        version: '10.8.2',
        format: 'npm-audit',
        category: 'sca',
        file: 'npm-audit.json',
        status: 'ok',
        sha256: sha256(audit),
      },
      {
        tool: 'gitleaks',
        version: '8.21.2',
        format: 'gitleaks',
        category: 'secrets',
        file: 'gitleaks.json',
        status: 'ok',
        sha256: tamper ? 'f'.repeat(64) : sha256(leaks),
      },
      { tool: 'semgrep', format: 'sarif', category: 'sast', file: null, status: 'not_installed', sha256: null },
    ],
  };
  writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(manifest));
  return { audit, leaks, manifest };
}

function fakeApi({ status = 201, sha = (body) => sha256(body.content), error = null } = {}) {
  const requests = [];
  const fetchImpl = async (url, options) => {
    const body = JSON.parse(options.body);
    requests.push({ url, body });
    if (status !== 201) return new Response(JSON.stringify({ error }), { status });
    return new Response(
      JSON.stringify({ id: String(requests.length), category: body.category ?? 'sca', rawSha256: sha(body) }),
      { status: 201 }
    );
  };
  return { requests, fetchImpl };
}

test('manifest uploads send each successful output exactly as written', async (t) => {
  const dir = tempDir(t);
  const { audit, leaks } = writeOutputs(dir);
  const api = fakeApi();
  const out = captured();
  const code = await importMain(['--assessment', '12', '--api', 'http://127.0.0.1:9/', dir], {
    env: {},
    fetchImpl: api.fetchImpl,
    log: out.log,
    error: out.log,
  });
  assert.equal(code, 0, out.text());
  assert.deepEqual(
    api.requests.map((request) => request.url),
    ['http://127.0.0.1:9/api/assessments/12/tool-runs', 'http://127.0.0.1:9/api/assessments/12/tool-runs']
  );
  assert.deepEqual(api.requests[0].body, {
    toolName: 'npm-audit',
    toolVersion: '10.8.2',
    format: 'npm-audit',
    category: 'sca',
    target: 'checkout',
    content: audit,
  });
  assert.equal(api.requests[1].body.content, leaks);
  assert.match(out.text(), /uploaded npm-audit\.json: tool run 1/);
  assert.ok(!out.text().includes('example-parser'), 'file contents are not printed');
});

test('uploads fail closed on hash mismatches, unsafe manifest paths and API errors', async (t) => {
  const dir = tempDir(t);
  writeOutputs(dir, { tamper: true });
  const api = fakeApi();
  const out = captured();
  const code = await importMain(['--assessment', '12', dir], {
    env: { OPENKRITT_API_URL: 'http://127.0.0.1:9' },
    fetchImpl: api.fetchImpl,
    log: out.log,
    error: out.log,
  });
  assert.equal(code, 1);
  assert.equal(api.requests.length, 1, 'the tampered gitleaks output is not sent');
  assert.match(out.text(), /gitleaks\.json: sha256 does not match the manifest/);

  const outside = path.join(dir, '..', `outside-${path.basename(dir)}.json`);
  writeFileSync(outside, '[]');
  t.after(() => rmSync(outside, { force: true }));
  symlinkSync(outside, path.join(dir, 'linked.json'));
  const entries = manifestEntries(
    {
      tools: [
        { tool: 'x', format: 'gitleaks', file: '../escape.json', status: 'ok', sha256: sha256('[]') },
        { tool: 'x', format: 'gitleaks', file: 'linked.json', status: 'ok', sha256: sha256('[]') },
        { tool: 'x', format: 'gitleaks', file: 'npm-audit.json', status: 'ok' },
        { tool: 'x', format: 'gitleaks', file: 'npm-audit.json', status: 'failed', sha256: 'a'.repeat(64) },
      ],
    },
    dir
  );
  assert.equal(entries.length, 3, 'only successful outputs are uploaded');
  const unsafe = captured();
  const result = await uploadEntries(entries, {
    api: 'http://127.0.0.1:9',
    assessmentId: '1',
    ...api,
    log: unsafe.log,
  });
  assert.equal(result.failed.length, 3);
  assert.match(unsafe.text(), /outside the output directory/);
  assert.match(unsafe.text(), /not a regular file/);
  assert.match(unsafe.text(), /no sha256/);
  assert.equal(api.requests.length, 1, 'nothing more was sent');

  const conflict = fakeApi({ status: 409, error: 'Tool output can only be added before the assessment starts.' });
  const rejected = captured();
  const conflictResult = await uploadEntries(
    manifestEntries(JSON.parse(readFileSync(path.join(dir, 'manifest.json'))), dir).slice(0, 1),
    {
      api: 'http://127.0.0.1:9',
      assessmentId: '1',
      fetchImpl: conflict.fetchImpl,
      log: rejected.log,
    }
  );
  assert.deepEqual(conflictResult.failed, ['npm-audit.json']);
  assert.match(rejected.text(), /HTTP 409: Tool output can only be added/);

  const mismatch = fakeApi({ sha: () => '0'.repeat(64) });
  const changed = captured();
  const mismatchResult = await uploadEntries(
    manifestEntries(JSON.parse(readFileSync(path.join(dir, 'manifest.json'))), dir).slice(0, 1),
    { api: 'http://127.0.0.1:9', assessmentId: '1', fetchImpl: mismatch.fetchImpl, log: changed.log }
  );
  assert.deepEqual(mismatchResult.failed, ['npm-audit.json']);
  assert.match(changed.text(), /stored a different sha256/);
});

test('single-file uploads, dry runs and argument validation', async (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, 'semgrep.sarif');
  writeFileSync(file, '{"version": "2.1.0", "runs": []}');
  const api = fakeApi();
  const out = captured();
  const code = await importMain(
    ['--assessment', '3', '--file', file, '--format', 'sarif', '--tool', 'semgrep', '--category', 'sast'],
    { env: {}, fetchImpl: api.fetchImpl, log: out.log, error: out.log }
  );
  assert.equal(code, 0, out.text());
  assert.equal(api.requests[0].url, 'http://localhost:3002/api/assessments/3/tool-runs');
  assert.equal(api.requests[0].body.category, 'sast');

  writeOutputs(dir);
  const dry = fakeApi();
  const dryOut = captured();
  assert.equal(
    await importMain(['--assessment', '3', '--dry-run', dir], {
      env: {},
      fetchImpl: dry.fetchImpl,
      log: dryOut.log,
      error: dryOut.log,
    }),
    0
  );
  assert.equal(dry.requests.length, 0);
  assert.match(dryOut.text(), /would upload npm-audit\.json/);

  assert.throws(() => parseImportArgs(['--assessment', '0', dir], {}), ImportUsageError);
  assert.throws(() => parseImportArgs(['--assessment', '1'], {}), /either an output directory/);
  assert.throws(
    () => parseImportArgs(['--assessment', '1', '--file', file, '--format', 'xml', '--tool', 't'], {}),
    /--format/
  );
  assert.throws(() => normalizeApiUrl('ftp://host'), ImportUsageError);
  assert.throws(() => normalizeApiUrl('http://user:pass@host'), /without credentials/);
  assert.equal(normalizeApiUrl('https://host:8443/base/'), 'https://host:8443/base');
});

// ---------------------------------------------------------------------------
// run-deterministic-tools.sh, with stub tools on a minimal PATH
// ---------------------------------------------------------------------------

const RUNNER = path.join(here, 'run-deterministic-tools.sh');
const UTILITIES = [
  'bash',
  'env',
  'sha256sum',
  'shasum',
  'cut',
  'tr',
  'head',
  'date',
  'basename',
  'rm',
  'mkdir',
  'node',
];

// System locations first: shell wrappers earlier on PATH may depend on the full PATH.
function findUtility(name) {
  if (name === 'node') return process.execPath;
  for (const dir of ['/usr/bin', '/bin', '/usr/local/bin', '/opt/homebrew/bin']) {
    if (existsSync(path.join(dir, name))) return path.join(dir, name);
  }
  const found = spawnSync('bash', ['-c', `command -v ${name}`], { encoding: 'utf8' }).stdout.trim();
  return found.startsWith('/') ? found : null;
}

function stubBin(dir) {
  const bin = path.join(dir, 'bin');
  mkdirSync(bin, { recursive: true });
  for (const utility of UTILITIES) {
    const found = findUtility(utility);
    if (found) symlinkSync(found, path.join(bin, utility));
  }
  const write = (name, body) => {
    writeFileSync(path.join(bin, name), `#!/usr/bin/env bash\n${body}\n`);
    chmodSync(path.join(bin, name), 0o755);
  };
  // Stubs write fixed reports where the real tools would.
  write(
    'osv-scanner',
    `case "$1" in --version) echo "osv-scanner version: 9.9.9"; exit 0;; esac
[ "$1 $2 $3" = "scan source --help" ] && exit 0
while [ $# -gt 0 ]; do [ "$1" = --output ] && out=$2; shift; done
printf '{"results": []}' >"$out"; exit 1`
  );
  write(
    'gitleaks',
    `[ "$1" = version ] && { echo 8.99.0; exit 0; }
while [ $# -gt 0 ]; do [ "$1" = --report-path ] && out=$2; shift; done
if [ -n "\${STUB_UNREDACTED:-}" ]; then
  printf '[{"RuleID":"generic-api-key","File":"app.env","Secret":"%s"}]' "${PLACEHOLDER_SECRET}" >"$out"
else
  printf '[{"RuleID":"generic-api-key","File":"app.env","Secret":"REDACTED","Match":"token=REDACTED"}]' >"$out"
fi`
  );
  write(
    'npm',
    `[ "$1" = --version ] && { echo 10.99.0; exit 0; }
printf '{"auditReportVersion": 2, "vulnerabilities": {}, "metadata": {}}'; exit 1`
  );
  return bin;
}

function runRunner(dir, target, outdir, env = {}) {
  const bin = stubBin(dir);
  return spawnSync(
    spawnSync('bash', ['-c', 'command -v bash'], { encoding: 'utf8' }).stdout.trim(),
    [RUNNER, target, outdir],
    {
      encoding: 'utf8',
      env: { PATH: bin, HOME: dir, ...env },
    }
  );
}

test('the runner records installed tools, hashes outputs and never runs inside the target', (t) => {
  const dir = tempDir(t);
  const target = path.join(dir, 'checkout');
  mkdirSync(target);
  writeFileSync(path.join(target, 'package-lock.json'), '{"lockfileVersion": 3, "packages": {}}');
  writeFileSync(path.join(target, '.gitleaks.toml'), '');
  const outdir = path.join(dir, 'out');
  const result = runRunner(dir, target, outdir);
  assert.equal(result.status, 0, result.stderr);
  const manifest = JSON.parse(readFileSync(path.join(outdir, 'manifest.json'), 'utf8'));
  assert.equal(manifest.target_name, 'checkout');
  const byTool = Object.fromEntries(manifest.tools.map((entry) => [entry.tool, entry]));
  assert.deepEqual(Object.keys(byTool).sort(), ['gitleaks', 'npm-audit', 'osv-scanner', 'semgrep', 'trivy']);
  for (const tool of ['osv-scanner', 'gitleaks', 'npm-audit']) {
    const entry = byTool[tool];
    assert.equal(entry.status, 'ok', `${tool}: ${JSON.stringify(entry)}`);
    assert.equal(entry.sha256, sha256(readFileSync(path.join(outdir, entry.file))));
  }
  assert.equal(byTool['osv-scanner'].version, 'osv-scanner version: 9.9.9');
  assert.equal(byTool['osv-scanner'].exit_code, 1);
  assert.match(byTool.gitleaks.command, /--redact/);
  assert.deepEqual(byTool.gitleaks.notes, ['the checkout has its own .gitleaks.toml, which gitleaks applies']);
  assert.equal(byTool['npm-audit'].format, 'npm-audit');
  assert.equal(byTool.trivy.status, 'not_installed');
  assert.equal(byTool.semgrep.status, 'not_installed');

  const inside = runRunner(path.join(dir, 'again'), target, path.join(target, 'out'));
  assert.equal(inside.status, 2);
  assert.match(inside.stderr, /configuration_error: the output directory must be outside the scanned tree/);
});

test('the runner deletes an unredacted gitleaks report and honors the tool selection', (t) => {
  const dir = tempDir(t);
  const target = path.join(dir, 'checkout');
  mkdirSync(target);
  const outdir = path.join(dir, 'out');
  const result = runRunner(dir, target, outdir, {
    STUB_UNREDACTED: '1',
    OPENKRITT_SECURITY_TOOLS: 'gitleaks,npm-audit',
  });
  assert.equal(result.status, 0, result.stderr);
  const manifest = JSON.parse(readFileSync(path.join(outdir, 'manifest.json'), 'utf8'));
  assert.deepEqual(
    manifest.tools.map((entry) => [entry.tool, entry.status]),
    [
      ['gitleaks', 'failed'],
      ['npm-audit', 'skipped'],
    ]
  );
  assert.equal(manifest.tools[0].sha256, null);
  assert.match(manifest.tools[0].notes.join(' '), /unredacted secret/);
  assert.throws(() => readFileSync(path.join(outdir, 'gitleaks.json')), /ENOENT/);
  assert.ok(!readFileSync(path.join(outdir, 'manifest.json'), 'utf8').includes(PLACEHOLDER_SECRET));
  assert.ok(!result.stdout.includes(PLACEHOLDER_SECRET) && !result.stderr.includes(PLACEHOLDER_SECRET));
});
