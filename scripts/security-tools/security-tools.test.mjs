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
  readdirSync,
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
// run-deterministic-tools.sh and fetch-tools.sh, with stub tools on a minimal PATH
// ---------------------------------------------------------------------------

const RUNNER = path.join(here, 'run-deterministic-tools.sh');
const FETCH_TOOLS = path.join(here, 'fetch-tools.sh');
const FETCH_DATA = path.join(here, 'fetch-data.sh');
const BASH = spawnSync('bash', ['-c', 'command -v bash'], { encoding: 'utf8' }).stdout.trim();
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
  'find',
  'grep',
  'sort',
  'wc',
  'tar',
  'gzip',
  'mktemp',
  'cp',
  'ln',
  'chmod',
  'uname',
  'cat',
];
const pins = Object.fromEntries(
  readFileSync(path.join(here, 'tool-versions.env'), 'utf8')
    .split('\n')
    .filter((line) => /^[A-Z_]+=/.test(line))
    .map((line) => line.split('='))
);

// System locations first: shell wrappers earlier on PATH may depend on the full PATH.
function findUtility(name) {
  if (name === 'node') return process.execPath;
  for (const dir of ['/usr/bin', '/bin', '/usr/local/bin', '/opt/homebrew/bin']) {
    if (existsSync(path.join(dir, name))) return path.join(dir, name);
  }
  const found = spawnSync('bash', ['-c', `command -v ${name}`], { encoding: 'utf8' }).stdout.trim();
  return found.startsWith('/') ? found : null;
}

function writeStub(bin, name, body) {
  writeFileSync(path.join(bin, name), `#!/usr/bin/env bash\n${body}\n`);
  chmodSync(path.join(bin, name), 0o755);
}

// Every stub logs where it ran and with which telemetry settings to $STUB_LOG, then writes a fixed report
// where the real tool would. $STUB_VERSION_<TOOL> overrides the version a stub reports.
function stubBin(dir) {
  const bin = path.join(dir, 'bin');
  mkdirSync(bin, { recursive: true });
  for (const utility of UTILITIES) {
    const found = findUtility(utility);
    if (found && !existsSync(path.join(bin, utility))) symlinkSync(found, path.join(bin, utility));
  }
  const log = (name) =>
    `printf '%s\\t%s\\t%s\\t%s\\n' "${name}" "$PWD" "\${SEMGREP_SEND_METRICS:-} \${SEMGREP_APP_TOKEN:-unset} \${DOTNET_CLI_TELEMETRY_OPTOUT:-}" "$*" >>"\${STUB_LOG:-/dev/null}"`;
  const outputArg = `while [ $# -gt 0 ]; do case "$1" in --output|--report-path) out=$2;; esac; shift; done`;
  writeStub(
    bin,
    'osv-scanner',
    `${log('osv-scanner')}
case "$1" in --version) echo "osv-scanner version: \${STUB_VERSION_OSV:-${pins.OSV_SCANNER_VERSION}}"; exit 0;; esac
[ "$1 $2 $3" = "scan source --help" ] && exit 0
[ -n "\${STUB_WRITE_TARGET:-}" ] && echo changed >"$STUB_WRITE_TARGET"
${outputArg}
printf '{"results": []}' >"$out"; exit 1`
  );
  writeStub(
    bin,
    'gitleaks',
    `${log('gitleaks')}
[ "$1" = version ] && { echo \${STUB_VERSION_GITLEAKS:-${pins.GITLEAKS_VERSION}}; exit 0; }
${outputArg}
if [ -n "\${STUB_UNREDACTED:-}" ]; then
  printf '[{"RuleID":"generic-api-key","File":"app.env","Secret":"%s"}]' "${PLACEHOLDER_SECRET}" >"$out"
else
  printf '[{"RuleID":"generic-api-key","File":"app.env","Secret":"REDACTED","Match":"token=REDACTED"}]' >"$out"
fi`
  );
  writeStub(
    bin,
    'trivy',
    `${log('trivy')}
[ "$1" = --version ] && { echo "Version: ${pins.TRIVY_VERSION}"; exit 0; }
${outputArg}
printf '{"SchemaVersion": 2, "Results": []}' >"$out"`
  );
  writeStub(
    bin,
    'semgrep',
    `${log('semgrep')}
[ "$1" = --version ] && { echo ${pins.SEMGREP_VERSION}; exit 0; }
args=" $* "
${outputArg}
case "$args" in *" --sarif "*) printf '{"version":"2.1.0","runs":[]}' >"$out";; *) printf '{"version":"${pins.SEMGREP_VERSION}","results":[],"errors":[]}' >"$out";; esac`
  );
  writeStub(
    bin,
    'checkov',
    `${log('checkov')}
[ "$1" = --version ] && { echo ${pins.CHECKOV_VERSION}; exit 0; }
printf '[{"check_type":"terraform","results":{"failed_checks":[]},"summary":{"checkov_version":"${pins.CHECKOV_VERSION}"}}]'; exit 1`
  );
  writeStub(
    bin,
    'npm',
    `${log('npm')}
[ "$1" = --version ] && { echo 10.99.0; exit 0; }
printf '{"auditReportVersion": 2, "vulnerabilities": {}, "metadata": {}}'; exit 1`
  );
  writeStub(
    bin,
    'dotnet',
    `${log('dotnet')}
case "$1" in
  --version) echo 8.0.404; exit 0;;
  restore) [ -n "\${STUB_RESTORE_FAILS:-}" ] && exit 1; exit 0;;
  list) printf '{"version":1,"parameters":"--vulnerable --include-transitive","projects":[]}'; exit 0;;
  build) for arg in "$@"; do case "$arg" in -p:ErrorLog=*) out=\${arg#-p:ErrorLog=}; out=\${out%\\%2Cversion=2};; esac; done
         printf '{"version":"2.1.0","runs":[]}' >"$out"; exit 1;;
esac`
  );
  return bin;
}

function runScript(script, dir, args, env = {}) {
  const bin = stubBin(dir);
  const pathEntries = [bin, ...(env.EXTRA_PATH ? [env.EXTRA_PATH] : [])];
  const { EXTRA_PATH, ...rest } = env;
  return spawnSync(BASH, [script, ...args], {
    encoding: 'utf8',
    env: { PATH: pathEntries.join(':'), HOME: dir, STUB_LOG: path.join(dir, 'stub.log'), ...rest },
  });
}

const runRunner = (dir, target, outdir, env = {}) => runScript(RUNNER, dir, [target, outdir], env);
const readManifest = (outdir) => JSON.parse(readFileSync(path.join(outdir, 'manifest.json'), 'utf8'));
const byFile = (manifest) =>
  Object.fromEntries(manifest.tools.map((entry) => [entry.file || `(${entry.tool})`, entry]));
const stubLog = (dir) => readFileSync(path.join(dir, 'stub.log'), 'utf8');

// A monorepo: an ASP.NET Core API and worker, a React app and an admin app, Terraform and a Dockerfile.
function monorepo(dir) {
  const target = path.join(dir, 'monorepo');
  for (const sub of ['src/Api', 'src/Worker', 'web', 'admin', 'infra', 'web/node_modules/dep']) {
    mkdirSync(path.join(target, sub), { recursive: true });
  }
  writeFileSync(path.join(target, 'src/Api/Api.csproj'), '<Project Sdk="Microsoft.NET.Sdk.Web" />');
  writeFileSync(path.join(target, 'src/Worker/Worker.csproj'), '<Project Sdk="Microsoft.NET.Sdk.Worker" />');
  writeFileSync(path.join(target, 'src/Api/Dockerfile'), 'FROM mcr.microsoft.com/dotnet/aspnet:8.0\n');
  writeFileSync(path.join(target, 'web/package-lock.json'), '{"lockfileVersion": 3, "packages": {}}');
  writeFileSync(path.join(target, 'admin/package-lock.json'), '{"lockfileVersion": 3, "packages": {}}');
  writeFileSync(path.join(target, 'web/node_modules/dep/package-lock.json'), '{}');
  writeFileSync(path.join(target, 'infra/main.tf'), 'resource "aws_s3_bucket" "logs" {}\n');
  return target;
}

function preparedData(dir) {
  const data = path.join(dir, 'data');
  mkdirSync(path.join(data, 'osv/osv-scalibr/npm'), { recursive: true });
  writeFileSync(path.join(data, 'osv/osv-scalibr/npm/all.zip'), 'x');
  mkdirSync(path.join(data, 'trivy/db'), { recursive: true });
  writeFileSync(path.join(data, 'trivy/db/trivy.db'), 'x');
  mkdirSync(path.join(data, 'semgrep-rules/csharp'), { recursive: true });
  mkdirSync(path.join(data, 'semgrep-rules/typescript'), { recursive: true });
  return data;
}

test('by default the runner is offline: tools that need the network or data are skipped with a reason', (t) => {
  const dir = tempDir(t);
  const target = monorepo(dir);
  writeFileSync(path.join(target, '.gitleaks.toml'), '');
  const outdir = path.join(dir, 'out');
  const result = runRunner(dir, target, outdir);
  assert.equal(result.status, 0, result.stderr);
  const manifest = readManifest(outdir);
  assert.equal(manifest.manifest_version, 2);
  assert.equal(manifest.offline, true);
  assert.equal(manifest.target_name, 'monorepo');
  assert.equal(manifest.target_files_modified, 0);
  assert.equal(manifest.pins_sha256, sha256(readFileSync(path.join(here, 'tool-versions.env'))));
  const entries = Object.fromEntries(manifest.tools.map((entry) => [entry.tool, entry]));
  const ok = manifest.tools.filter((entry) => entry.status === 'ok').map((entry) => entry.tool);
  assert.deepEqual(ok.sort(), ['checkov', 'gitleaks', 'trivy-config']);
  for (const entry of manifest.tools.filter((item) => item.status === 'ok')) {
    assert.equal(entry.sha256, sha256(readFileSync(path.join(outdir, entry.file))));
    assert.match(entry.started_at, /^\d{4}-\d\d-\d\dT/);
    assert.match(entry.finished_at, /^\d{4}-\d\d-\d\dT/);
    assert.equal(entry.skipped_reason, null);
  }
  assert.equal(entries.gitleaks.version, pins.GITLEAKS_VERSION);
  assert.equal(entries.gitleaks.pin, `${pins.GITLEAKS_VERSION}:match`);
  assert.match(entries.gitleaks.command, /--redact/);
  assert.deepEqual(entries.gitleaks.notes, ['the checkout has its own .gitleaks.toml, which gitleaks applies']);
  assert.equal(entries.gitleaks.target, 'monorepo', 'a label, never a host path');
  assert.match(entries['osv-scanner'].skipped_reason, /offline vulnerability database not found/);
  assert.match(entries['trivy-fs'].skipped_reason, /offline Trivy database not found/);
  assert.match(entries['trivy-image'].skipped_reason, /no built image archive/);
  assert.match(entries.semgrep.skipped_reason, /no rules found .*fetch-data\.sh/);
  assert.match(entries['npm-audit'].skipped_reason, /queries the registry/);
  assert.match(entries.dotnet.skipped_reason, /not enabled/);
  for (const skipped of manifest.tools.filter((entry) => entry.status === 'skipped')) {
    assert.equal(skipped.sha256, null);
    assert.equal(skipped.file, null);
  }
  // The trivy config scan ran offline against pinned, local checks only.
  assert.match(entries['trivy-config'].command, /--disable-telemetry/);
  assert.match(entries['trivy-config'].command, /--skip-check-update/);
  assert.match(entries.checkov.command, /--skip-download/);
  assert.match(entries.checkov.command, /--skip-framework secrets sca_package sca_image/);
});

function fsRealpath(value) {
  return spawnSync('bash', ['-c', `cd "${value}" && pwd -P`], { encoding: 'utf8' }).stdout.trim();
}

test('with data and network allowed the runner runs every applicable tool once per project', (t) => {
  const dir = tempDir(t);
  const target = monorepo(dir);
  const data = preparedData(dir);
  writeFileSync(path.join(dir, 'api.tar'), 'image');
  const outdir = path.join(dir, 'out');
  const result = runRunner(dir, target, outdir, {
    OPENKRITT_ALLOW_NETWORK: '1',
    OPENKRITT_DATA_DIR: data,
    OPENKRITT_TRIVY_IMAGES: path.join(dir, 'api.tar'),
    OPENKRITT_DOTNET: '1',
    OPENKRITT_DOTNET_BUILD: '1',
  });
  assert.equal(result.status, 0, result.stderr);
  const manifest = readManifest(outdir);
  assert.equal(manifest.offline, false);
  const files = byFile(manifest);
  const okFiles = manifest.tools.filter((entry) => entry.status === 'ok').map((entry) => entry.file);
  assert.deepEqual(okFiles.sort(), [
    'checkov.json',
    'dotnet-vulnerable-src_Api_Api.csproj.json',
    'dotnet-vulnerable-src_Worker_Worker.csproj.json',
    'gitleaks.json',
    'npm-audit-admin.json',
    'npm-audit-web.json',
    'osv-scanner.json',
    'roslyn-src_Api_Api.csproj.sarif',
    'roslyn-src_Worker_Worker.csproj.sarif',
    'semgrep.json',
    'trivy-config.json',
    'trivy-fs.json',
    'trivy-image-1.json',
  ]);
  // Per-project npm audit: the target names the lockfile directory; node_modules lockfiles are ignored.
  assert.equal(files['npm-audit-web.json'].target, 'web');
  assert.equal(files['npm-audit-admin.json'].target, 'admin');
  assert.equal(files['npm-audit-web.json'].format, 'npm-audit');
  // Tools whose output holds absolute paths record the root to strip.
  assert.equal(files['osv-scanner.json'].target, 'monorepo');
  assert.equal(files['semgrep.json'].format, 'semgrep');
  assert.equal(files['semgrep.json'].category, 'sast');
  assert.equal(files['trivy-image-1.json'].category, 'container');
  assert.equal(files['checkov.json'].format, 'checkov');
  const dotnet = files['dotnet-vulnerable-src_Api_Api.csproj.json'];
  assert.equal(dotnet.format, 'dotnet-vulnerable');
  assert.equal(dotnet.version, '8.0.404');
  assert.equal(dotnet.target, 'monorepo');
  assert.match(
    dotnet.command,
    /\/dotnet\/monorepo\/src\/Api\/Api\.csproj/,
    'dotnet ran on a copy, not on the checkout'
  );
  assert.match(dotnet.command, /package --vulnerable --include-transitive --format json/);
  assert.equal(files['roslyn-src_Api_Api.csproj.sarif'].format, 'sarif');
  assert.equal(files['roslyn-src_Api_Api.csproj.sarif'].category, 'sast');
  assert.match(files['roslyn-src_Api_Api.csproj.sarif'].command, /ErrorLog=.*%2Cversion=2/);
  assert.equal(files['osv-scanner.json'].exit_code, 1);
  assert.match(files['semgrep.json'].command, /--metrics=off/);
  assert.match(files['semgrep.json'].command, /--disable-version-check/);
  assert.ok(!files['osv-scanner.json'].command.includes('--offline'));
  assert.ok(files['trivy-fs.json'].command.includes('--cache-dir'));
  assert.ok(!files['trivy-fs.json'].command.includes('--skip-db-update'));

  // No tool ran inside the tree, none saw a token or had telemetry on, and the tree is untouched.
  const target_real = fsRealpath(target);
  for (const line of stubLog(dir).trim().split('\n')) {
    const [tool, cwd, environment] = line.split('\t');
    assert.ok(!cwd.startsWith(target_real), `${tool} ran in ${cwd}`);
    if (tool === 'semgrep') assert.equal(environment.trim(), 'off unset 1');
  }
  assert.equal(manifest.target_files_modified, 0);
  assert.ok(
    manifest.tools.every((entry) => !entry.target || !path.isAbsolute(entry.target)),
    'no manifest target is a host path'
  );
  assert.ok(!existsSync(path.join(target, 'src/Api/obj')), 'nothing was restored in the checkout');
  // The scratch directory is gone: the output directory holds the outputs and the manifest only.
  assert.ok(!readdirSync(outdir).some((name) => name.startsWith('.work-')));
  assert.deepEqual(readdirSync(outdir).sort(), [...okFiles, 'manifest.json'].sort());
});

test('a tool at another version than the pin is skipped unless unpinned runs are allowed', (t) => {
  const dir = tempDir(t);
  const target = monorepo(dir);
  const outdir = path.join(dir, 'out');
  const env = { OPENKRITT_SECURITY_TOOLS: 'gitleaks,checkov', STUB_VERSION_GITLEAKS: '8.1.0' };
  const strict = readManifestAfter(runRunner(dir, target, outdir, env), outdir);
  const gitleaks = strict.tools.find((entry) => entry.tool === 'gitleaks');
  assert.equal(gitleaks.status, 'skipped');
  assert.match(gitleaks.skipped_reason, new RegExp(`is not the pinned ${pins.GITLEAKS_VERSION}`));
  assert.equal(strict.tools.find((entry) => entry.tool === 'checkov').status, 'ok');

  const loose = readManifestAfter(runRunner(dir, target, outdir, { ...env, OPENKRITT_ALLOW_UNPINNED: '1' }), outdir);
  const run = loose.tools.find((entry) => entry.tool === 'gitleaks');
  assert.equal(run.status, 'ok');
  assert.equal(run.pin, `${pins.GITLEAKS_VERSION}:mismatch`);
  assert.match(run.notes.join(' '), /running unpinned version "8\.1\.0"/);
});

function readManifestAfter(result, outdir) {
  assert.equal(result.status, 0, result.stderr);
  return readManifest(outdir);
}

test('tools are never run from the scanned tree and not-applicable tools are skipped with a reason', (t) => {
  const dir = tempDir(t);
  const target = path.join(dir, 'checkout');
  mkdirSync(path.join(target, 'tools'), { recursive: true });
  writeFileSync(path.join(target, 'README.md'), 'nothing to scan\n');
  // A "semgrep" planted in the checkout and put on PATH must not be used.
  writeStub(path.join(target, 'tools'), 'semgrep', 'echo planted');
  const outdir = path.join(dir, 'out');
  const rules = path.join(dir, 'rules');
  mkdirSync(rules);
  const result = runRunner(dir, target, outdir, {
    EXTRA_PATH: path.join(target, 'tools'),
    OPENKRITT_SEMGREP_CONFIG: rules,
    OPENKRITT_ALLOW_NETWORK: '1',
    PATH_PLACEHOLDER: '',
  });
  assert.equal(result.status, 0, result.stderr);
  const entries = Object.fromEntries(readManifest(outdir).tools.map((entry) => [entry.tool, entry]));
  // The stub bin dir has semgrep too, and it comes first on PATH: the planted one is only a later candidate.
  assert.equal(entries.semgrep.status, 'ok');
  assert.ok(!stubLog(dir).includes('planted'));
  assert.match(entries.checkov.skipped_reason, /no infrastructure-as-code files/);
  assert.match(entries['trivy-config'].skipped_reason, /no infrastructure-as-code files/);
  assert.match(entries['trivy-image'].skipped_reason, /no Dockerfile/);
  assert.match(entries['npm-audit'].skipped_reason, /no package-lock\.json/);
  assert.match(entries['osv-scanner'].skipped_reason, /no supported lockfile/);
  assert.match(entries['trivy-fs'].skipped_reason, /no supported lockfile/);
});

test('a tool that resolves inside the scanned tree is refused', (t) => {
  const dir = tempDir(t);
  const target = path.join(dir, 'checkout');
  mkdirSync(path.join(target, 'tools'), { recursive: true });
  writeStub(path.join(target, 'tools'), 'checkov', 'echo planted');
  writeFileSync(path.join(target, 'Dockerfile'), 'FROM scratch\n');
  const outdir = path.join(dir, 'out');
  // Only the tree's own tools directory is on PATH (plus the utilities).
  const bin = stubBin(dir);
  rmSync(path.join(bin, 'checkov'));
  const result = spawnSync(BASH, [RUNNER, target, outdir], {
    encoding: 'utf8',
    env: { PATH: `${bin}:${path.join(target, 'tools')}`, HOME: dir, STUB_LOG: path.join(dir, 'stub.log') },
  });
  assert.equal(result.status, 0, result.stderr);
  const checkov = readManifest(outdir).tools.find((entry) => entry.tool === 'checkov');
  assert.equal(checkov.status, 'skipped');
  assert.match(checkov.skipped_reason, /inside the scanned tree; tools are never run from the checkout/);
});

test('the runner fails when a tool writes to the scanned tree', (t) => {
  const dir = tempDir(t);
  const target = monorepo(dir);
  const outdir = path.join(dir, 'out');
  const result = runRunner(dir, target, outdir, {
    OPENKRITT_ALLOW_NETWORK: '1',
    OPENKRITT_DATA_DIR: preparedData(dir),
    OPENKRITT_SECURITY_TOOLS: 'osv-scanner',
    STUB_WRITE_TARGET: path.join(target, 'written-by-tool.txt'),
  });
  assert.equal(result.status, 3);
  assert.match(result.stderr, /changed during the run/);
  assert.equal(readManifest(outdir).target_files_modified, 1);
});

test('a failed dotnet restore skips that project without stopping the run', (t) => {
  const dir = tempDir(t);
  const target = monorepo(dir);
  const outdir = path.join(dir, 'out');
  const result = runRunner(dir, target, outdir, {
    OPENKRITT_ALLOW_NETWORK: '1',
    OPENKRITT_DOTNET: '1',
    OPENKRITT_SECURITY_TOOLS: 'dotnet,gitleaks',
    STUB_RESTORE_FAILS: '1',
  });
  assert.equal(result.status, 0, result.stderr);
  const manifest = readManifest(outdir);
  const skipped = manifest.tools.filter((entry) => entry.tool === 'dotnet');
  assert.equal(skipped.length, 2);
  assert.ok(skipped.every((entry) => entry.status === 'skipped' && /dotnet restore failed/.test(entry.skipped_reason)));
  assert.equal(manifest.tools.find((entry) => entry.tool === 'gitleaks').status, 'ok');
});

test('the semgrep SARIF format and local rules are honored; registry rules are not', (t) => {
  const dir = tempDir(t);
  const target = monorepo(dir);
  const outdir = path.join(dir, 'out');
  const rules = path.join(dir, 'rules');
  mkdirSync(rules);
  const sarif = readManifestAfter(
    runRunner(dir, target, outdir, {
      OPENKRITT_SECURITY_TOOLS: 'semgrep',
      OPENKRITT_SEMGREP_CONFIG: rules,
      OPENKRITT_SEMGREP_FORMAT: 'sarif',
    }),
    outdir
  );
  assert.deepEqual(
    [sarif.tools[0].status, sarif.tools[0].file, sarif.tools[0].format],
    ['ok', 'semgrep.sarif', 'sarif']
  );
  const registry = readManifestAfter(
    runRunner(dir, target, outdir, { OPENKRITT_SECURITY_TOOLS: 'semgrep', OPENKRITT_SEMGREP_CONFIG: 'p/default' }),
    outdir
  );
  assert.equal(registry.tools[0].status, 'skipped');
  assert.match(registry.tools[0].skipped_reason, /only uses local rules/);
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
  const manifest = readManifest(outdir);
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

test('the runner refuses an output directory inside the tree and a tree inside the output directory', (t) => {
  const dir = tempDir(t);
  const target = path.join(dir, 'checkout');
  mkdirSync(target);
  const inside = runRunner(dir, target, path.join(target, 'out'));
  assert.equal(inside.status, 2);
  assert.match(inside.stderr, /configuration_error: the output directory must be outside the scanned tree/);
  const enclosing = runRunner(dir, target, dir);
  assert.equal(enclosing.status, 2);
  assert.match(enclosing.stderr, /the scanned tree must be outside the output directory/);
});

test('manifest entries carry a per-output target that the importer sends', (t) => {
  const dir = tempDir(t);
  const target = monorepo(dir);
  const outdir = path.join(dir, 'out');
  const result = runRunner(dir, target, outdir, {
    OPENKRITT_ALLOW_NETWORK: '1',
    OPENKRITT_SECURITY_TOOLS: 'npm-audit,gitleaks',
  });
  assert.equal(result.status, 0, result.stderr);
  const entries = manifestEntries(readManifest(outdir), outdir);
  const targets = Object.fromEntries(entries.map((entry) => [entry.name, entry.target]));
  assert.equal(targets['npm-audit-web.json'], 'web');
  assert.equal(targets['gitleaks.json'], 'monorepo');
  assert.deepEqual([...new Set(entries.map((entry) => entry.format))].sort(), ['gitleaks', 'npm-audit']);
  // Manifests written before targets were recorded fall back to the tree name.
  const legacy = manifestEntries(
    { target_name: 'repo', tools: [{ tool: 'x', status: 'ok', file: 'a.json', format: 'sarif' }] },
    outdir
  );
  assert.equal(legacy[0].target, 'repo');
});

// ---------------------------------------------------------------------------
// fetch-tools.sh: pinned checksums
// ---------------------------------------------------------------------------

function fakeRelease(dir) {
  // A fake gitleaks release archive, a checksum file that pins it, and a curl that serves it.
  const bin = stubBin(dir);
  const payload = path.join(dir, 'payload');
  mkdirSync(payload);
  writeStub(payload, 'gitleaks', 'echo fake gitleaks');
  const archive = path.join(dir, 'archive.tar.gz');
  assert.equal(spawnSync('tar', ['-czf', archive, '-C', payload, 'gitleaks']).status, 0);
  const os = process.platform === 'darwin' ? 'darwin' : 'linux';
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
  const asset = `gitleaks_${pins.GITLEAKS_VERSION}_${os}_${arch}.tar.gz`;
  writeStub(
    bin,
    'curl',
    `printf '%s\\n' "$*" >>"${dir}/curl.log"
while [ $# -gt 0 ]; do [ "$1" = --output ] && out=$2; shift; done
cp "${archive}" "$out"`
  );
  const checksums = path.join(dir, 'checksums.txt');
  writeFileSync(checksums, `# test pins\n${sha256(readFileSync(archive))}  ${asset}\n`);
  return { checksums, asset, bin };
}

test('fetch-tools.sh installs a tool only after its download matches the pinned SHA-256', (t) => {
  const dir = tempDir(t);
  const { checksums, asset } = fakeRelease(dir);
  const install = path.join(dir, 'install');
  const result = runScript(FETCH_TOOLS, dir, [install, 'gitleaks'], { OPENKRITT_CHECKSUMS_FILE: checksums });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stderr, new RegExp(`verified  ${asset.replace(/\./g, '\\.')} sha256 [0-9a-f]{64}`));
  const curl = readFileSync(path.join(dir, 'curl.log'), 'utf8');
  assert.match(
    curl,
    new RegExp(`--proto =https .*https://github\\.com/gitleaks/gitleaks/releases/download/v${pins.GITLEAKS_VERSION}/`)
  );
  assert.equal(spawnSync(path.join(install, 'bin/gitleaks'), { encoding: 'utf8' }).stdout.trim(), 'fake gitleaks');
});

test('fetch-tools.sh deletes a download whose SHA-256 differs and refuses unpinned assets', (t) => {
  const dir = tempDir(t);
  const { asset } = fakeRelease(dir);
  const install = path.join(dir, 'install');
  const wrong = path.join(dir, 'wrong.txt');
  writeFileSync(wrong, `${'0'.repeat(64)}  ${asset}\n`);
  const mismatch = runScript(FETCH_TOOLS, dir, [install, 'gitleaks'], { OPENKRITT_CHECKSUMS_FILE: wrong });
  assert.equal(mismatch.status, 2);
  assert.match(mismatch.stderr, /SHA-256 mismatch for .*the download was deleted/);
  assert.ok(!existsSync(path.join(install, 'bin/gitleaks')));
  assert.equal(
    spawnSync('bash', ['-c', `ls -A "${install}" | grep -c fetch`], { encoding: 'utf8' }).stdout.trim(),
    '0'
  );

  const empty = path.join(dir, 'empty.txt');
  writeFileSync(empty, '# nothing pinned\n');
  const missing = runScript(FETCH_TOOLS, dir, [install, 'gitleaks'], { OPENKRITT_CHECKSUMS_FILE: empty });
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /no pinned SHA-256 for .* refusing to download it/);
  assert.equal(
    readFileSync(path.join(dir, 'curl.log'), 'utf8').trim().split('\n').length,
    1,
    'only the first run downloaded'
  );
});

test('fetch-tools.sh refuses semgrep and checkov without a hash lock', (t) => {
  const dir = tempDir(t);
  stubBin(dir);
  const install = path.join(dir, 'install');
  const result = runScript(FETCH_TOOLS, dir, [install, 'semgrep'], { OPENKRITT_LOCKS_DIR: path.join(dir, 'no-locks') });
  assert.equal(result.status, 2);
  assert.match(
    result.stderr,
    /no hash lock .*semgrep-.*\.txt for semgrep; create one with pip-compile --generate-hashes/
  );
  assert.ok(!existsSync(path.join(install, 'venvs')));
});

test('the pinned versions and checksums are consistent', () => {
  const checksums = readFileSync(path.join(here, 'tool-checksums.txt'), 'utf8');
  for (const [name, version] of [
    ['gitleaks', pins.GITLEAKS_VERSION],
    ['osv-scanner', pins.OSV_SCANNER_VERSION],
    ['trivy', pins.TRIVY_VERSION],
  ]) {
    const lines = checksums.split('\n').filter((line) => new RegExp(`^[0-9a-f]{64}  ${name}[_-]`).test(line));
    assert.ok(lines.length >= 4, `${name} has pins for linux and macOS on both architectures`);
    if (name !== 'osv-scanner')
      assert.ok(
        lines.every((line) => line.includes(version)),
        `${name} lines match ${version}`
      );
    assert.ok(checksums.includes(`/v${version}/`), `${name} provenance URL names v${version}`);
  }
  for (const key of ['GITLEAKS', 'OSV_SCANNER', 'TRIVY', 'SEMGREP', 'CHECKOV']) {
    assert.match(pins[`${key}_VERSION`], /^\d+\.\d+\.\d+$/);
  }
  assert.match(pins.SEMGREP_RULES_COMMIT, /^[0-9a-f]{40}$/);
  // fetch-data.sh is documented to run in a data directory and take a repository argument.
  assert.equal(spawnSync(BASH, ['-n', FETCH_DATA]).status, 0);
});
