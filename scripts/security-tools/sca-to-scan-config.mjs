#!/usr/bin/env node
/**
 * Convert software-composition-analysis output into the scan configuration
 * block that dependency-focused workflows read:
 *
 *   { "deterministic_tools": { "sca": [component, ...], "source": {...} } }
 *
 * component = { ecosystem, package, version, version_kind, advisories: [advisory, ...], ... }
 * advisory  = { id, aliases, severity, summary, affected_ranges, cwe, fixed_versions, references }
 *
 * Inputs: OSV-Scanner JSON (`osv-scanner --format json`) and npm audit JSON
 * (`npm audit --json`, auditReportVersion 2). Both are first-class inputs.
 * npm audit reports affected ranges, not installed versions; pass --lockfile
 * (package-lock.json or npm-shrinkwrap.json) to resolve the installed versions.
 *
 * The output depends only on the inputs and the flags (no network, no clock
 * unless --generated-at is omitted, in which case the input file's
 * modification time is used). Node standard library only.
 *
 * Usage:
 *   node scripts/security-tools/sca-to-scan-config.mjs <input.json>
 *     [--format osv-scanner|npm-audit] [--lockfile <path>] [--tool-version <version>]
 *     [--generated-at <ISO 8601 time>] [--root <dir>] [--output <file>]
 */
import { createHash } from 'node:crypto';
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const SCA_INPUT_FORMATS = Object.freeze(['osv-scanner', 'npm-audit']);
export const MAX_INPUT_BYTES = 64 * 1024 * 1024;

const TOOL_NAMES = Object.freeze({ 'osv-scanner': 'osv-scanner', 'npm-audit': 'npm audit' });
const GHSA_PATTERN = /GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}/i;
const CWE_PATTERN = /^(?:CWE)?[-_ ]?(\d{1,5})$/i;
const LIMITS = Object.freeze({ name: 200, version: 100, summary: 300, list: 50, ranges: 20, text: 500 });

export class ScaInputError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScaInputError';
  }
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function text(value, limit = LIMITS.text) {
  if (typeof value !== 'string' && typeof value !== 'number') return '';
  const cleaned = String(value)
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .trim();
  return cleaned.length > limit ? `${cleaned.slice(0, limit - 3)}...` : cleaned;
}

// Code-point order, independent of the locale.
function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function uniqueSorted(values, limit = LIMITS.list) {
  return [...new Set(values.filter(Boolean))].sort(compareText).slice(0, limit);
}

function uniqueInOrder(values, limit = LIMITS.list) {
  return [...new Set(values.filter(Boolean))].slice(0, limit);
}

/** "CWE-79", "cwe_79", "79" and 79 all become "CWE-79"; anything else is null. */
export function normalizeCwe(value) {
  const match = CWE_PATTERN.exec(String(value ?? '').trim());
  if (!match) return null;
  const number = Number(match[1]);
  return number > 0 ? `CWE-${number}` : null;
}

function cweList(values) {
  const cwes = uniqueInOrder((Array.isArray(values) ? values : []).map(normalizeCwe));
  return cwes.sort((left, right) => Number(left.slice(4)) - Number(right.slice(4)));
}

export function detectScaFormat(raw) {
  if (isObject(raw) && raw.auditReportVersion === 2 && isObject(raw.vulnerabilities)) return 'npm-audit';
  if (isObject(raw) && Array.isArray(raw.results)) return 'osv-scanner';
  if (isObject(raw) && isObject(raw.advisories) && raw.auditReportVersion === undefined) {
    throw new ScaInputError('npm audit reports before auditReportVersion 2 are not supported; use npm 7 or later.');
  }
  throw new ScaInputError(
    'Input is neither OSV-Scanner JSON (results array) nor npm audit JSON (auditReportVersion 2).'
  );
}

// ---------------------------------------------------------------------------
// OSV-Scanner
// ---------------------------------------------------------------------------

function osvPackageMatches(affected, packageName) {
  const name = isObject(affected?.package) ? affected.package.name : undefined;
  return !name || name === packageName;
}

/** Affected ranges of one OSV vulnerability for one package, as ">=a <b" or ">=a <=c" strings. */
export function osvAffectedRanges(vulnerability, packageName) {
  const ranges = [];
  for (const affected of Array.isArray(vulnerability?.affected) ? vulnerability.affected : []) {
    if (!isObject(affected) || !osvPackageMatches(affected, packageName)) continue;
    for (const range of Array.isArray(affected.ranges) ? affected.ranges : []) {
      let introduced = '';
      let fixed = '';
      let last = '';
      for (const event of Array.isArray(range?.events) ? range.events : []) {
        if (!isObject(event)) continue;
        if (event.introduced) introduced = text(event.introduced, LIMITS.version);
        if (event.fixed) fixed = text(event.fixed, LIMITS.version);
        if (event.last_affected) last = text(event.last_affected, LIMITS.version);
      }
      const parts = [];
      if (introduced) parts.push(`>=${introduced}`);
      if (fixed) parts.push(`<${fixed}`);
      else if (last) parts.push(`<=${last}`);
      if (parts.length) ranges.push(parts.join(' '));
    }
  }
  return ranges;
}

function osvFixedVersions(vulnerability, packageName) {
  const fixed = [];
  for (const affected of Array.isArray(vulnerability?.affected) ? vulnerability.affected : []) {
    if (!isObject(affected) || !osvPackageMatches(affected, packageName)) continue;
    for (const range of Array.isArray(affected.ranges) ? affected.ranges : []) {
      for (const event of Array.isArray(range?.events) ? range.events : []) {
        if (isObject(event) && event.fixed) fixed.push(text(event.fixed, LIMITS.version));
      }
    }
  }
  return fixed;
}

function osvCwes(vulnerability) {
  const values = [];
  if (isObject(vulnerability.database_specific)) values.push(...(vulnerability.database_specific.cwe_ids || []));
  for (const affected of Array.isArray(vulnerability.affected) ? vulnerability.affected : []) {
    if (isObject(affected?.database_specific)) values.push(...(affected.database_specific.cwe_ids || []));
  }
  return values;
}

function osvSeverity(members) {
  for (const member of members) {
    const severity = isObject(member.database_specific) ? text(member.database_specific.severity, 20) : '';
    if (severity) return severity.toLowerCase();
  }
  return 'unknown';
}

function osvSummary(members) {
  for (const member of members) {
    const summary = text(member.summary, LIMITS.summary);
    if (summary) return summary;
  }
  for (const member of members) {
    const firstLine = typeof member.details === 'string' ? member.details.split('\n')[0] : '';
    const details = text(firstLine, LIMITS.summary);
    if (details) return details;
  }
  return '';
}

function relativeManifest(sourcePath, root) {
  const value = text(sourcePath, 1000).replaceAll('\\', '/');
  if (!value) return '';
  if (root) {
    const prefix = `${root.replaceAll('\\', '/').replace(/\/+$/, '')}/`;
    if (value.startsWith(prefix)) return value.slice(prefix.length);
  }
  return value.startsWith('/') || /^[A-Za-z]:\//.test(value) ? path.posix.basename(value) : value;
}

/** Components from an OSV-Scanner report; one advisory per vulnerability group. */
export function osvToComponents(raw, { root = null } = {}) {
  if (!isObject(raw) || !Array.isArray(raw.results)) {
    throw new ScaInputError('OSV-Scanner input must be an object with a results array.');
  }
  const components = [];
  for (const result of raw.results) {
    if (!isObject(result)) continue;
    const manifest = relativeManifest(isObject(result.source) ? result.source.path : '', root);
    for (const entry of Array.isArray(result.packages) ? result.packages : []) {
      if (!isObject(entry) || !isObject(entry.package)) continue;
      const packageName = text(entry.package.name, LIMITS.name);
      if (!packageName) continue;
      const vulnerabilities = new Map();
      for (const item of Array.isArray(entry.vulnerabilities) ? entry.vulnerabilities : []) {
        if (isObject(item) && item.id) vulnerabilities.set(text(item.id, LIMITS.name), item);
      }
      let groups = (Array.isArray(entry.groups) ? entry.groups : [])
        .filter((group) => isObject(group) && Array.isArray(group.ids) && group.ids.length)
        .map((group) => group.ids.map((id) => text(id, LIMITS.name)));
      if (!groups.length) groups = [...vulnerabilities.keys()].map((id) => [id]);
      const advisories = [];
      for (const group of groups) {
        const members = group.filter((id) => vulnerabilities.has(id)).map((id) => vulnerabilities.get(id));
        if (!members.length) continue;
        const ids = [...group].sort((left, right) => {
          const ghsa = Number(!/^GHSA-/i.test(left)) - Number(!/^GHSA-/i.test(right));
          return ghsa || compareText(left, right);
        });
        const id = ids[0];
        const lead = vulnerabilities.get(id) || members[0];
        const ordered = [lead, ...members.filter((member) => member !== lead)];
        const aliases = uniqueSorted(
          ordered
            .flatMap((member) => [member.id, ...(Array.isArray(member.aliases) ? member.aliases : [])])
            .map((alias) => text(alias, LIMITS.name))
        ).filter((alias) => alias !== id);
        advisories.push({
          id,
          aliases,
          severity: osvSeverity(ordered),
          summary: osvSummary(ordered),
          affected_ranges: uniqueInOrder(
            ordered.flatMap((member) => osvAffectedRanges(member, packageName)),
            LIMITS.ranges
          ),
          cwe: cweList(ordered.flatMap(osvCwes)),
          fixed_versions: uniqueInOrder(ordered.flatMap((member) => osvFixedVersions(member, packageName))),
          references: [],
        });
      }
      if (!advisories.length) continue;
      const version = text(entry.package.version, LIMITS.version);
      components.push({
        ecosystem: text(entry.package.ecosystem, LIMITS.name) || 'unknown',
        package: packageName,
        version,
        version_kind: version ? 'installed' : 'unknown',
        manifests: manifest ? [manifest] : [],
        advisories,
      });
    }
  }
  return mergeComponents(components);
}

// ---------------------------------------------------------------------------
// npm audit (auditReportVersion 2)
// ---------------------------------------------------------------------------

/** GHSA id from the advisory URL, else npm-advisory-<source>. */
export function npmAdvisoryId(advisory) {
  const match = GHSA_PATTERN.exec(String(advisory?.url ?? ''));
  if (match) return `GHSA-${match[0].slice(5).toLowerCase()}`;
  const source = text(advisory?.source, 50);
  return source ? `npm-advisory-${source}` : 'unknown-advisory';
}

function lockfileNames(node) {
  return String(node)
    .split('node_modules/')
    .map((segment) => segment.replace(/\/+$/, ''))
    .filter(Boolean);
}

/** Installed version of an npm audit node path ("node_modules/a/node_modules/b") in a lockfile, or ''. */
export function lockfileVersion(lockfile, node) {
  if (!isObject(lockfile)) return '';
  if (isObject(lockfile.packages)) {
    const entry = lockfile.packages[node];
    return isObject(entry) ? text(entry.version, LIMITS.version) : '';
  }
  let dependencies = lockfile.dependencies;
  let entry = null;
  for (const name of lockfileNames(node)) {
    entry = isObject(dependencies) ? dependencies[name] : null;
    if (!isObject(entry)) return '';
    dependencies = entry.dependencies;
  }
  return entry ? text(entry.version, LIMITS.version) : '';
}

/** Components from an npm audit report; installed versions come from the lockfile when given. */
export function npmAuditToComponents(raw, { lockfile = null } = {}) {
  if (!isObject(raw) || raw.auditReportVersion !== 2 || !isObject(raw.vulnerabilities)) {
    throw new ScaInputError('npm audit input must be `npm audit --json` output with auditReportVersion 2.');
  }
  const components = [];
  for (const key of Object.keys(raw.vulnerabilities).sort(compareText)) {
    const entry = raw.vulnerabilities[key];
    if (!isObject(entry)) continue;
    const packageName = text(entry.name || key, LIMITS.name);
    const advisories = new Map();
    for (const advisory of Array.isArray(entry.via) ? entry.via : []) {
      // String entries name another vulnerable package; its own entry carries the advisory.
      if (!isObject(advisory)) continue;
      if (text(advisory.name || advisory.dependency || packageName, LIMITS.name) !== packageName) continue;
      const id = npmAdvisoryId(advisory);
      if (advisories.has(id)) continue;
      const source = text(advisory.source, 50);
      const fix = isObject(entry.fixAvailable) && entry.fixAvailable.name === packageName ? entry.fixAvailable : null;
      advisories.set(id, {
        id,
        aliases: source && id !== `npm-advisory-${source}` ? [`npm-advisory-${source}`] : [],
        severity: (text(advisory.severity, 20) || text(entry.severity, 20) || 'unknown').toLowerCase(),
        summary: text(advisory.title, LIMITS.summary),
        affected_ranges: text(advisory.range, LIMITS.version) ? [text(advisory.range, LIMITS.version)] : [],
        cwe: cweList(advisory.cwe),
        fixed_versions: fix && text(fix.version, LIMITS.version) ? [text(fix.version, LIMITS.version)] : [],
        references: text(advisory.url, 1000) ? [text(advisory.url, 1000)] : [],
      });
    }
    if (!advisories.size) continue;
    const nodes = Array.isArray(entry.nodes) ? entry.nodes.filter((node) => typeof node === 'string') : [];
    const installed = lockfile ? uniqueSorted(nodes.map((node) => lockfileVersion(lockfile, node))) : [];
    const versions = installed.length
      ? installed.map((version) => ({ version, version_kind: 'installed' }))
      : [{ version: text(entry.range, LIMITS.version), version_kind: 'affected_range' }];
    for (const { version, version_kind } of versions) {
      components.push({
        ecosystem: 'npm',
        package: packageName,
        version,
        version_kind,
        direct: Boolean(entry.isDirect),
        advisories: [...advisories.values()],
      });
    }
  }
  return mergeComponents(components);
}

// ---------------------------------------------------------------------------
// Assembly
// ---------------------------------------------------------------------------

// One component per ecosystem/package/version; advisories merged by id; stable order.
function mergeComponents(components) {
  const merged = new Map();
  for (const component of components) {
    const key = [component.ecosystem, component.package, component.version, component.version_kind].join('\u0000');
    const existing = merged.get(key);
    if (!existing) {
      merged.set(key, { ...component, advisories: [...component.advisories] });
      continue;
    }
    if (component.manifests) existing.manifests = uniqueSorted([...(existing.manifests || []), ...component.manifests]);
    if (component.direct) existing.direct = true;
    const ids = new Set(existing.advisories.map((advisory) => advisory.id));
    for (const advisory of component.advisories) if (!ids.has(advisory.id)) existing.advisories.push(advisory);
  }
  return [...merged.values()]
    .map((component) => ({
      ...component,
      ...(component.manifests ? { manifests: uniqueSorted(component.manifests) } : {}),
      advisories: [...component.advisories].sort((left, right) => compareText(left.id, right.id)),
    }))
    .sort(
      (left, right) =>
        compareText(left.ecosystem, right.ecosystem) ||
        compareText(left.package, right.package) ||
        compareText(left.version, right.version) ||
        compareText(left.version_kind, right.version_kind)
    );
}

function sha256(content) {
  return createHash('sha256').update(content).digest('hex');
}

export function normalizeGeneratedAt(value) {
  if (value === null || value === undefined || value === '') return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) throw new ScaInputError('--generated-at must be an ISO 8601 date and time.');
  return date.toISOString();
}

/**
 * Build the scan configuration block. `inputText` and `lockfileText` are the
 * exact bytes (string or Buffer) of the files, used for the source hashes.
 */
export function buildScaConfig({
  inputText,
  format = null,
  lockfileText = null,
  toolVersion = null,
  generatedAt = null,
  root = null,
}) {
  let raw;
  try {
    raw = JSON.parse(String(inputText));
  } catch {
    throw new ScaInputError('The input file is not valid JSON.');
  }
  const inputFormat = format || detectScaFormat(raw);
  if (!SCA_INPUT_FORMATS.includes(inputFormat)) {
    throw new ScaInputError(`--format must be one of: ${SCA_INPUT_FORMATS.join(', ')}.`);
  }
  let lockfile = null;
  if (lockfileText !== null && lockfileText !== undefined) {
    try {
      lockfile = JSON.parse(String(lockfileText));
    } catch {
      throw new ScaInputError('The lockfile is not valid JSON.');
    }
    if (!isObject(lockfile) || !(isObject(lockfile.packages) || isObject(lockfile.dependencies))) {
      throw new ScaInputError('The lockfile must be a package-lock.json or npm-shrinkwrap.json file.');
    }
  }
  const sca = inputFormat === 'npm-audit' ? npmAuditToComponents(raw, { lockfile }) : osvToComponents(raw, { root });
  const source = {
    tool: TOOL_NAMES[inputFormat],
    input_format: inputFormat,
    tool_version: text(toolVersion, LIMITS.version) || null,
    generated_at: normalizeGeneratedAt(generatedAt),
    input_sha256: sha256(inputText),
  };
  if (lockfile) source.lockfile_sha256 = sha256(lockfileText);
  return { deterministic_tools: { sca, source } };
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

const USAGE = `Usage: node scripts/security-tools/sca-to-scan-config.mjs <input.json>
  [--format osv-scanner|npm-audit] [--lockfile <package-lock.json>] [--tool-version <version>]
  [--generated-at <ISO 8601 time>] [--root <dir>] [--output <file>]`;

const VALUE_FLAGS = new Set(['--format', '--lockfile', '--tool-version', '--generated-at', '--root', '--output']);

export function parseArgs(argv) {
  const options = { input: null };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') return { help: true };
    if (VALUE_FLAGS.has(arg)) {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('--')) throw new ScaInputError(`${arg} needs a value.`);
      options[arg.slice(2).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())] = value;
      index += 1;
    } else if (arg.startsWith('--')) {
      throw new ScaInputError(`Unknown option ${arg}.`);
    } else if (options.input === null) {
      options.input = arg;
    } else {
      throw new ScaInputError('Give exactly one input file.');
    }
  }
  if (!options.input) throw new ScaInputError('Give the OSV-Scanner or npm audit JSON file to convert.');
  return options;
}

function readBounded(file, label) {
  const size = statSync(file).size;
  if (size > MAX_INPUT_BYTES) throw new ScaInputError(`The ${label} is larger than ${MAX_INPUT_BYTES} bytes.`);
  return readFileSync(file);
}

export function main(argv = process.argv.slice(2), { stdout = process.stdout, stderr = process.stderr } = {}) {
  try {
    const options = parseArgs(argv);
    if (options.help) {
      stdout.write(`${USAGE}\n`);
      return 0;
    }
    const inputText = readBounded(options.input, 'input file');
    const config = buildScaConfig({
      inputText,
      format: options.format ?? null,
      lockfileText: options.lockfile ? readBounded(options.lockfile, 'lockfile') : null,
      toolVersion: options.toolVersion ?? null,
      generatedAt: options.generatedAt ?? statSync(options.input).mtime.toISOString(),
      root: options.root ? path.resolve(options.root) : null,
    });
    const output = `${JSON.stringify(config, null, 2)}\n`;
    if (options.output) writeFileSync(options.output, output);
    else stdout.write(output);
    return 0;
  } catch (error) {
    // File contents are never echoed; only our own messages and file-system error codes.
    const message =
      error instanceof ScaInputError ? error.message : `${error.code || 'Error'}: could not read or write a file.`;
    stderr.write(`sca-to-scan-config: ${message}\n${error instanceof ScaInputError ? `${USAGE}\n` : ''}`);
    return 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  process.exitCode = main();
}
