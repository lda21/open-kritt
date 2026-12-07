#!/usr/bin/env node
/**
 * Upload deterministic tool output to a security assessment
 * (POST /api/assessments/:id/tool-runs). Tool output can only be added before
 * the assessment starts collecting: create it with "autoStart": false, import,
 * then set its status to "pending".
 *
 * Usage:
 *   # every successful output listed in a run-deterministic-tools.sh manifest
 *   node scripts/security-tools/import-tool-results.mjs --assessment <id> [--api <url>] [--dry-run] <outdir>
 *
 *   # one file
 *   node scripts/security-tools/import-tool-results.mjs --assessment <id> [--api <url>] --file <path>
 *     --format <format> --tool <name> [--tool-version <version>] [--category <category>] [--target <text>]
 *
 * The API defaults to $OPENKRITT_API_URL or http://localhost:3002. Each file is
 * uploaded exactly as written, after its sha256 is checked against the
 * manifest; the sha256 the API reports must match too. File contents are never
 * printed. Node standard library only.
 */
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const TOOL_INPUT_FORMATS = Object.freeze([
  'sarif',
  'cyclonedx',
  'osv-scanner',
  'gitleaks',
  'trivy',
  'npm-audit',
  'semgrep',
  'dotnet-vulnerable',
  'checkov',
]);
export const TOOL_CATEGORIES = Object.freeze(['sca', 'secrets', 'iac', 'sast', 'container', 'other']);
export const MAX_TOOL_CONTENT_BYTES = 10 * 1024 * 1024;
export const DEFAULT_API_URL = 'http://localhost:3002';
const REQUEST_TIMEOUT_MS = 120_000;

export class ImportUsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ImportUsageError';
  }
}

function sha256(content) {
  return createHash('sha256').update(content).digest('hex');
}

export function normalizeApiUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new ImportUsageError('--api must be an http(s) URL such as http://localhost:3002.');
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    throw new ImportUsageError('--api must be an http(s) URL without credentials.');
  }
  return url.href.replace(/\/+$/, '');
}

export function parseAssessmentId(value) {
  if (typeof value !== 'string' || !/^[1-9]\d{0,18}$/.test(value)) {
    throw new ImportUsageError('--assessment must be a positive integer id.');
  }
  return value;
}

/** The upload entries of a manifest: successful outputs whose file is a plain name inside `dir`. */
export function manifestEntries(manifest, dir) {
  if (!manifest || typeof manifest !== 'object' || !Array.isArray(manifest.tools)) {
    throw new ImportUsageError('manifest.json must contain a tools array.');
  }
  const defaultTarget = typeof manifest.target_name === 'string' ? manifest.target_name.slice(0, 1000) : null;
  return manifest.tools
    .filter((entry) => entry && typeof entry === 'object' && entry.status === 'ok')
    .map((entry) => {
      const file = typeof entry.file === 'string' ? entry.file : '';
      // Only plain file names: a manifest cannot point outside its directory.
      const safe = file && path.basename(file) === file && file !== '.' && file !== '..';
      return {
        file: safe ? path.join(dir, file) : null,
        name: file || '(missing file name)',
        toolName: String(entry.tool || ''),
        toolVersion: entry.version ? String(entry.version) : null,
        format: String(entry.format || ''),
        category: entry.category ? String(entry.category) : null,
        // The runner records, per output, the root that absolute paths in it lie under, or the
        // project directory for npm audit; older manifests only have the name of the tree.
        target:
          (typeof entry.target === 'string' && entry.target ? entry.target.slice(0, 1000) : defaultTarget) || null,
        sha256: typeof entry.sha256 === 'string' ? entry.sha256.toLowerCase() : null,
        fromManifest: true,
      };
    });
}

function readUpload(entry) {
  if (!entry.file) return { error: 'the manifest names a file outside the output directory' };
  if (!TOOL_INPUT_FORMATS.includes(entry.format)) return { error: `unsupported format "${entry.format}"` };
  if (!entry.toolName) return { error: 'the tool name is missing' };
  if (entry.fromManifest && !/^[0-9a-f]{64}$/.test(entry.sha256 || '')) {
    return { error: 'the manifest has no sha256 for this file' };
  }
  let stats;
  try {
    // Manifest entries must be regular files, not links to elsewhere.
    stats = entry.fromManifest ? lstatSync(entry.file) : statSync(entry.file);
  } catch (error) {
    return { error: `cannot read the file (${error.code || 'error'})` };
  }
  if (!stats.isFile()) return { error: 'not a regular file' };
  if (stats.size > MAX_TOOL_CONTENT_BYTES) return { error: `larger than ${MAX_TOOL_CONTENT_BYTES} bytes (10 MiB)` };
  const bytes = readFileSync(entry.file);
  const digest = sha256(bytes);
  if (entry.sha256 && entry.sha256 !== digest) return { error: 'sha256 does not match the manifest' };
  return { text: bytes.toString('utf8'), digest };
}

async function responseError(response) {
  let body = null;
  try {
    body = await response.json();
  } catch {
    // Not JSON; report the status only.
  }
  const details = Array.isArray(body?.errors)
    ? body.errors.map((item) => `${item.field}: ${item.message}`).join('; ')
    : '';
  return `HTTP ${response.status}${body?.error ? `: ${body.error}` : ''}${details ? ` (${details})` : ''}`;
}

/** Upload entries one by one. Returns { uploaded, failed } lists; never throws for a single entry. */
export async function uploadEntries(
  entries,
  { api, assessmentId, dryRun = false, fetchImpl = fetch, log = (line) => process.stdout.write(`${line}\n`) }
) {
  const uploaded = [];
  const failed = [];
  for (const entry of entries) {
    const upload = readUpload(entry);
    if (upload.error) {
      failed.push(entry.name);
      log(`failed   ${entry.name}: ${upload.error}`);
      continue;
    }
    if (dryRun) {
      log(`would upload ${entry.name} (${entry.format}, sha256 ${upload.digest})`);
      uploaded.push(entry.name);
      continue;
    }
    try {
      const response = await fetchImpl(`${api}/api/assessments/${assessmentId}/tool-runs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          toolName: entry.toolName,
          ...(entry.toolVersion ? { toolVersion: entry.toolVersion } : {}),
          format: entry.format,
          ...(entry.category ? { category: entry.category } : {}),
          ...(entry.target ? { target: entry.target } : {}),
          content: upload.text,
        }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (response.status !== 201) {
        failed.push(entry.name);
        log(`failed   ${entry.name}: ${await responseError(response)}`);
        continue;
      }
      const run = await response.json();
      if (run.rawSha256 !== upload.digest) {
        failed.push(entry.name);
        log(`failed   ${entry.name}: the API stored a different sha256 (tool run ${run.id})`);
        continue;
      }
      uploaded.push(entry.name);
      log(`uploaded ${entry.name}: tool run ${run.id} (${run.category}, sha256 ${run.rawSha256})`);
    } catch (error) {
      failed.push(entry.name);
      log(`failed   ${entry.name}: ${error.name === 'TimeoutError' ? 'request timed out' : 'request failed'}`);
    }
  }
  return { uploaded, failed };
}

const VALUE_FLAGS = new Set([
  '--assessment',
  '--api',
  '--file',
  '--format',
  '--tool',
  '--tool-version',
  '--category',
  '--target',
]);

export function parseArgs(argv, env = process.env) {
  const options = { dir: null, dryRun: false };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') return { help: true };
    if (arg === '--dry-run') {
      options.dryRun = true;
    } else if (VALUE_FLAGS.has(arg)) {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('--')) throw new ImportUsageError(`${arg} needs a value.`);
      options[arg.slice(2).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())] = value;
      index += 1;
    } else if (arg.startsWith('--')) {
      throw new ImportUsageError(`Unknown option ${arg}.`);
    } else if (options.dir === null) {
      options.dir = arg;
    } else {
      throw new ImportUsageError('Give one output directory.');
    }
  }
  options.assessment = parseAssessmentId(options.assessment);
  options.api = normalizeApiUrl(options.api || env.OPENKRITT_API_URL || DEFAULT_API_URL);
  if (Boolean(options.file) === Boolean(options.dir)) {
    throw new ImportUsageError('Give either an output directory with manifest.json or --file.');
  }
  if (options.file) {
    if (!TOOL_INPUT_FORMATS.includes(options.format)) {
      throw new ImportUsageError(`--format must be one of: ${TOOL_INPUT_FORMATS.join(', ')}.`);
    }
    if (!options.tool) throw new ImportUsageError('--tool is required with --file.');
    if (options.category && !TOOL_CATEGORIES.includes(options.category)) {
      throw new ImportUsageError(`--category must be one of: ${TOOL_CATEGORIES.join(', ')}.`);
    }
  }
  return options;
}

const USAGE = `Usage:
  node scripts/security-tools/import-tool-results.mjs --assessment <id> [--api <url>] [--dry-run] <outdir>
  node scripts/security-tools/import-tool-results.mjs --assessment <id> [--api <url>] --file <path>
    --format <${TOOL_INPUT_FORMATS.join('|')}> --tool <name> [--tool-version <version>] [--category <category>] [--target <text>]`;

export async function main(argv = process.argv.slice(2), { env = process.env, fetchImpl = fetch, log, error } = {}) {
  const out = log || ((line) => process.stdout.write(`${line}\n`));
  const err = error || ((line) => process.stderr.write(`${line}\n`));
  let options;
  let entries;
  try {
    options = parseArgs(argv, env);
    if (options.help) {
      out(USAGE);
      return 0;
    }
    if (options.file) {
      entries = [
        {
          file: path.resolve(options.file),
          name: path.basename(options.file),
          toolName: options.tool,
          toolVersion: options.toolVersion || null,
          format: options.format,
          category: options.category || null,
          target: options.target || null,
          sha256: null,
        },
      ];
    } else {
      const dir = path.resolve(options.dir);
      let manifest;
      try {
        manifest = JSON.parse(readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
      } catch {
        throw new ImportUsageError(`Cannot read ${path.join(dir, 'manifest.json')} as JSON.`);
      }
      entries = manifestEntries(manifest, dir);
    }
  } catch (caught) {
    if (!(caught instanceof ImportUsageError)) throw caught;
    err(`import-tool-results: ${caught.message}\n${USAGE}`);
    return 2;
  }
  if (!entries.length) {
    out('Nothing to upload: the manifest lists no successful tool output.');
    return 0;
  }
  const { failed } = await uploadEntries(entries, {
    api: options.api,
    assessmentId: options.assessment,
    dryRun: options.dryRun,
    fetchImpl,
    log: out,
  });
  return failed.length ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  process.exitCode = await main();
}
