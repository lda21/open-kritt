// Prompt hygiene lint for workflow seeds.
//
// Built-in workflow prompts must stay generic: they are sent to scanning agents for
// every target, so they must not leak details of a particular code base. The lint
// checks each seed for:
//   validation      the same validation the API applies to user workflows
//   variable        {{references}} that do not exist at the step's depth
//   absolute-path   absolute file-system paths
//   route-path      concrete URL route paths and URLs
//   file-name       concrete file names with extensions
//   secret-literal  quoted secret-like literals
//   denylist        operator-supplied tokens (WORKFLOW_PROMPT_DENYLIST_FILE)
//
// The denylist lets operators (for example benchmark maintainers) check that no
// prompt contains target-specific tokens without committing those tokens. Violations
// name the denylist entry by its line number, never by its text.

import fs from 'node:fs';

import {
  BUILTIN_KEYS,
  isExtraRef,
  isMultiOutputDepthKey,
  multiOutputDepthKey,
  normalizeOutputFormat,
  parseRefs,
} from '../../src/lib/constants.js';
import { validateWorkflow } from '../../src/lib/validation.js';

export const PROMPT_DENYLIST_ENV = 'WORKFLOW_PROMPT_DENYLIST_FILE';

const FILESYSTEM_ROOTS = [
  'bin',
  'boot',
  'dev',
  'etc',
  'home',
  'lib',
  'lib64',
  'media',
  'mnt',
  'opt',
  'private',
  'proc',
  'root',
  'run',
  'sbin',
  'srv',
  'sys',
  'tmp',
  'usr',
  'var',
  'workspace',
  'app',
  'data',
  'users',
  'volumes',
  'applications',
  'library',
];

const FILE_EXTENSIONS = [
  'js',
  'mjs',
  'cjs',
  'jsx',
  'ts',
  'tsx',
  'py',
  'pyw',
  'go',
  'java',
  'kt',
  'kts',
  'scala',
  'groovy',
  'rb',
  'php',
  'cs',
  'fs',
  'vb',
  'rs',
  'c',
  'cc',
  'cpp',
  'cxx',
  'h',
  'hpp',
  'swift',
  'm',
  'mm',
  'dart',
  'ex',
  'exs',
  'erl',
  'clj',
  'lua',
  'pl',
  'sh',
  'bash',
  'zsh',
  'ps1',
  'bat',
  'cmd',
  'yml',
  'yaml',
  'json',
  'jsonc',
  'toml',
  'xml',
  'ini',
  'cfg',
  'conf',
  'config',
  'env',
  'properties',
  'lock',
  'tf',
  'tfvars',
  'hcl',
  'gradle',
  'sql',
  'html',
  'htm',
  'vue',
  'svelte',
  'erb',
  'ejs',
  'hbs',
  'pug',
  'jsp',
  'aspx',
  'cshtml',
  'twig',
  'jinja',
  'j2',
  'pem',
  'key',
  'crt',
  'cer',
  'p12',
  'pfx',
  'jks',
  'csv',
  'md',
  'txt',
  'log',
  'zip',
  'tar',
  'gz',
  'jar',
  'war',
  'dll',
  'exe',
];

const WELL_KNOWN_DEFAULT_SECRETS = [
  'changeme',
  'changeit',
  'secret',
  'supersecret',
  'password',
  'passw0rd',
  'p@ssw0rd',
  'letmein',
  'hunter2',
  'keyboard cat',
  's3cr3t',
  '123456',
  'admin123',
  'qwerty',
];

const KNOWN_SECRET_FORMATS = [
  /AKIA[0-9A-Z]{16}/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
  /\bsk-[A-Za-z0-9_-]{16,}/,
  /\bAIza[0-9A-Za-z_-]{30,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}/,
];

const ABSOLUTE_PATH_RE = new RegExp(
  String.raw`(?:^|[\s(\[{"'\x60=,;])(\/(?:${FILESYSTEM_ROOTS.join('|')})(?:\/[^\s"'\x60)\]},;]*)?)(?=$|[\s"'\x60)\]},;.:])`,
  'gi'
);
const HOME_OR_WINDOWS_PATH_RE = /(?:^|[\s(["'`=,;])((?:~\/|[A-Za-z]:\\)[^\s"'`)\]},;]+)/g;
const URL_RE = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'`)\]}>]+/gi;
const ROUTE_PATH_RE = /(?:^|[\s(["'`=,;])(\/[A-Za-z0-9_~.-]+(?:\/[A-Za-z0-9_~.:{}<>*-]*)*)/g;
const FILE_NAME_RE = new RegExp(
  String.raw`(?:^|[^\w.\/-])((?:\/?[\w.-]+\/)*[\w-]*\.(?:${FILE_EXTENSIONS.join('|')}))(?![\w-])`,
  'gi'
);
const QUOTED_RE = /"([^"\n]{1,200})"|'([^'\n]{1,200})'|`([^`\n]{1,200})`|“([^”\n]{1,200})”/g;
const SECRET_ASSIGNMENT_RE =
  /\b(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret)\b\s*[:=]\s*(["'`])([^"'`\s]{4,})\1/gi;

function shannonEntropy(text) {
  const counts = new Map();
  for (const char of text) counts.set(char, (counts.get(char) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function isSecretLikeLiteral(value) {
  const text = String(value ?? '').trim();
  if (!text) return false;
  if (KNOWN_SECRET_FORMATS.some((pattern) => pattern.test(text))) return true;
  if (WELL_KNOWN_DEFAULT_SECRETS.includes(text.toLowerCase())) return true;
  if (/\s/.test(text)) return false;
  if (/^[0-9a-f]{32,}$/i.test(text)) return true;
  if (text.length < 20) return false;
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((pattern) => pattern.test(text)).length;
  return classes >= 3 && /[0-9]/.test(text) && shannonEntropy(text) >= 3.5;
}

function snippet(text, index, length) {
  const start = Math.max(0, index - 30);
  const end = Math.min(text.length, index + length + 30);
  return text.slice(start, end).replace(/\s+/g, ' ').trim();
}

function matches(re, text) {
  re.lastIndex = 0;
  return [...text.matchAll(re)];
}

export function hygieneViolations(text) {
  const violations = [];
  const value = typeof text === 'string' ? text : '';
  const seen = new Set();
  const push = (rule, match, captured) => {
    const index = match.index + match[0].indexOf(captured);
    const key = `${rule}:${index}`;
    if (seen.has(key)) return;
    seen.add(key);
    violations.push({ rule, match: captured, context: snippet(value, index, captured.length) });
  };

  const urlSpans = [];
  for (const match of matches(URL_RE, value)) {
    urlSpans.push([match.index, match.index + match[0].length]);
    push('route-path', match, match[0]);
  }
  const insideUrl = (index) => urlSpans.some(([start, end]) => index >= start && index < end);

  const absoluteStarts = new Set();
  for (const match of matches(ABSOLUTE_PATH_RE, value)) {
    const index = match.index + match[0].indexOf(match[1]);
    if (insideUrl(index)) continue;
    absoluteStarts.add(index);
    push('absolute-path', match, match[1]);
  }
  for (const match of matches(HOME_OR_WINDOWS_PATH_RE, value)) push('absolute-path', match, match[1]);
  for (const match of matches(ROUTE_PATH_RE, value)) {
    const index = match.index + match[0].indexOf(match[1]);
    if (insideUrl(index) || absoluteStarts.has(index)) continue;
    push('route-path', match, match[1]);
  }
  for (const match of matches(FILE_NAME_RE, value)) {
    const index = match.index + match[0].indexOf(match[1]);
    if (insideUrl(index)) continue;
    push('file-name', match, match[1]);
  }
  for (const match of matches(QUOTED_RE, value)) {
    const literal = match[1] ?? match[2] ?? match[3] ?? match[4];
    if (isSecretLikeLiteral(literal)) push('secret-literal', match, match[0]);
  }
  for (const match of matches(SECRET_ASSIGNMENT_RE, value)) {
    const literal = match[2];
    if (/^(?:<[^>]*>|\$\{.*\}|\{\{.*\}\}|redacted|x+|\*+)$/i.test(literal)) continue;
    push('secret-literal', match, match[0]);
  }
  return violations;
}

// Parse a denylist file: one token per line, matched case-insensitively. Blank lines
// and lines starting with `#` are ignored. Fails closed: an unreadable file or a
// file without tokens is an error, never a silently skipped check.
export function loadPromptDenylist(filePath) {
  let text;
  try {
    text = fs.readFileSync(filePath, 'utf8');
  } catch (error) {
    throw new Error(`Cannot read the prompt denylist file (${error.code || 'read error'}).`, { cause: error });
  }
  const tokens = [];
  text.split(/\r?\n/).forEach((raw, index) => {
    const token = raw.trim();
    if (!token || token.startsWith('#')) return;
    tokens.push({ token: token.toLowerCase(), line: index + 1 });
  });
  if (!tokens.length) throw new Error('The prompt denylist file contains no tokens.');
  return tokens;
}

export function denylistFromEnv(env = process.env) {
  const filePath = env[PROMPT_DENYLIST_ENV];
  if (filePath === undefined || filePath === '') return null;
  return loadPromptDenylist(filePath);
}

function seedLevels(seed) {
  return (Array.isArray(seed?.levels) ? seed.levels : []).map((level) => ({
    depth: Number(level?.depth),
    multiOutput: Boolean(level?.multiOutput),
    consumesAll: Boolean(level?.consumeAll ?? level?.consumesAll),
    outputFormat: level?.outputFormat ?? {},
    steps: Array.isArray(level?.steps) ? level.steps : [],
  }));
}

function outputKeys(outputFormat) {
  try {
    return normalizeOutputFormat(outputFormat);
  } catch {
    return {};
  }
}

// Variables available at each depth, following the same rules as the API: built-ins
// plus earlier depths' output keys, where a consume-all depth collapses everything
// above it into multi_output_depth_<N>.
export function availableVariablesByDepth(levels) {
  const sorted = [...levels].sort((a, b) => a.depth - b.depth);
  const byDepth = new Map(sorted.map((level) => [level.depth, level]));
  const result = new Map();
  let available = new Set(BUILTIN_KEYS);
  for (const level of sorted) {
    result.set(level.depth, new Set(available));
    const consumer = byDepth.get(level.depth + 1);
    if (consumer && consumer.consumesAll && consumer.depth > 0) {
      const collapsed = new Set(BUILTIN_KEYS);
      for (const key of available) if (isMultiOutputDepthKey(key)) collapsed.add(key);
      collapsed.add(multiOutputDepthKey(level.depth));
      available = collapsed;
    } else {
      for (const key of Object.keys(outputKeys(level.outputFormat))) available.add(key);
    }
  }
  return result;
}

function validationViolations(seed, levels) {
  try {
    validateWorkflow({ name: seed?.name, description: seed?.description, levels });
    return [];
  } catch (error) {
    if (!Array.isArray(error?.errors)) throw error;
    return error.errors.map(({ field, message }) => ({ rule: 'validation', location: field, message }));
  }
}

function seedTexts(seed) {
  const texts = [
    { location: 'name', text: seed?.name },
    { location: 'description', text: seed?.description },
  ];
  for (const level of Array.isArray(seed?.levels) ? seed.levels : []) {
    const keys = Object.keys(level?.outputFormat && typeof level.outputFormat === 'object' ? level.outputFormat : {});
    texts.push({ location: `levels[depth=${level?.depth}].outputFormat`, text: keys.join(' ') });
    (Array.isArray(level?.steps) ? level.steps : []).forEach((step, index) => {
      texts.push({ location: `levels[depth=${level?.depth}].steps[${index}].name`, text: step?.name });
      texts.push({ location: `levels[depth=${level?.depth}].steps[${index}].content`, text: step?.content });
    });
  }
  return texts.filter(({ text }) => typeof text === 'string');
}

// Lint one workflow seed (the defaultWorkflowSeeds.json shape). Returns a list of
// { workflow, rule, location, message } objects; an empty list means clean.
export function lintWorkflowSeed(seed, { denylist = null, hygiene = true, allowExtra = false } = {}) {
  const workflow = typeof seed?.name === 'string' ? seed.name : '<unnamed>';
  const levels = seedLevels(seed);
  const violations = validationViolations(seed, levels);

  const available = availableVariablesByDepth(levels);
  for (const level of levels) {
    const keys = available.get(level.depth) || new Set(BUILTIN_KEYS);
    level.steps.forEach((step, index) => {
      const location = `levels[depth=${level.depth}].steps[${index}].content`;
      for (const ref of new Set(parseRefs(step?.content || ''))) {
        if (keys.has(ref)) continue;
        if (allowExtra && isExtraRef(ref)) continue;
        violations.push({
          rule: 'variable',
          location,
          message: isExtraRef(ref)
            ? `{{${ref}}} needs a per-scan extra value, which built-in workflows must not require.`
            : `{{${ref}}} is not available at depth ${level.depth}.`,
        });
      }
    });
  }

  const texts = seedTexts(seed);
  if (hygiene) {
    for (const { location, text } of texts) {
      if (location.endsWith('.outputFormat')) continue;
      for (const violation of hygieneViolations(text)) {
        violations.push({
          rule: violation.rule,
          location,
          message: `${violation.rule} "${violation.rule === 'secret-literal' ? '<redacted>' : violation.match}" near: ${
            violation.rule === 'secret-literal' ? '<redacted>' : violation.context
          }`,
        });
      }
    }
  }

  if (denylist?.length) {
    for (const { location, text } of texts) {
      const lower = text.toLowerCase();
      for (const { token, line } of denylist) {
        if (lower.includes(token)) {
          violations.push({
            rule: 'denylist',
            location,
            message: `contains the operator denylist entry on line ${line}.`,
          });
        }
      }
    }
  }

  return violations.map((violation) => ({ workflow, ...violation }));
}

export function lintWorkflowSeeds(seeds, options = {}) {
  return (Array.isArray(seeds) ? seeds : []).flatMap((seed) => lintWorkflowSeed(seed, options));
}

export function formatViolations(violations) {
  return violations
    .map(({ workflow, rule, location, message }) => `${workflow} :: ${location} [${rule}] ${message}`)
    .join('\n');
}
