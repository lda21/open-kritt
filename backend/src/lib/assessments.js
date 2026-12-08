// Validation, transitions, tool-output sanitizing and serialization for
// security assessments (public.security_assessments and workflows.assessment_*).
// Everything here is pure so it can be tested without a database; the route
// file only adds the Prisma queries and transactions.

import { createHash } from 'node:crypto';

import {
  CODEX_ACCESS_PROGRAM_KEY,
  storedCodexAccessProgram,
  validateCodexAccessProgram,
} from './codexAccessProgram.js';
import { launchView } from './assessmentLaunch.js';
import { LOCAL_SNAPSHOT_REVISION } from './constants.js';
import { isFullCommitSha } from './repositoryRefs.js';
import { scanSourceRevision } from './serialize.js';
import { validateModelSelection, ValidationError } from './validation.js';

export const ASSESSMENT_STATUSES = Object.freeze([
  'pending',
  'running',
  'completed',
  'failed',
  'stopped',
  // Launched together with the member scans (043): waiting for them, or for an operator decision.
  'waiting_for_scans',
  'needs_decision',
]);
export const ASSESSMENT_STAGES = Object.freeze([
  'collect',
  'tool_normalize',
  'dedupe',
  'validation',
  'ranking',
  'applicability',
  'requirements',
  'surface',
  'report',
  'completed',
]);
export const STAGE_TOGGLES = Object.freeze(['dedupe', 'validation', 'ranking', 'requirements']);
export const ASVS_LEVELS = Object.freeze([1, 2, 3]);
export const DEFAULT_ASVS_LEVEL = 2;
export const MIN_MEMBER_SCANS = 1;
export const MAX_MEMBER_SCANS = 50;
export const DEFAULT_ASSESSMENT_JOB_LIMIT = 300;
export const MAX_ASSESSMENT_JOB_LIMIT = 5000;
export const MAX_DEPLOYMENT_CONTEXT_CHARS = 20_000;
// Optional attacker model given to validation and ranking (the engine documents a default).
export const MAX_ATTACKER_MODEL_CHARS = 4_000;
export const MAX_ASSESSMENT_NAME_CHARS = 200;

// User-requested status changes. The engine moves pending -> running -> completed|failed.
export const ASSESSMENT_TRANSITIONS = Object.freeze({
  pending: Object.freeze(['stopped']),
  running: Object.freeze(['stopped']),
  stopped: Object.freeze(['pending']),
  failed: Object.freeze(['pending']),
  completed: Object.freeze([]),
  waiting_for_scans: Object.freeze(['stopped']),
  needs_decision: Object.freeze(['stopped']),
});
export const DELETABLE_ASSESSMENT_STATUSES = Object.freeze(['completed', 'failed', 'stopped']);
// Tool output can be imported until the engine plans the collect stage.
export const TOOL_RUN_ACCEPTING_STATUSES = Object.freeze(['pending', 'stopped', 'waiting_for_scans', 'needs_decision']);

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
export const DEFAULT_TOOL_CATEGORY = Object.freeze({
  sarif: 'other',
  cyclonedx: 'sca',
  'osv-scanner': 'sca',
  gitleaks: 'secrets',
  trivy: 'other',
  'npm-audit': 'sca',
  semgrep: 'sast',
  'dotnet-vulnerable': 'sca',
  checkov: 'iac',
});
export const MAX_TOOL_CONTENT_BYTES = 10 * 1024 * 1024;
// The request may carry the content as an escaped JSON string, which can be up
// to twice its size; the content cap above is enforced separately.
export const TOOL_RUN_BODY_LIMIT_BYTES = 2 * MAX_TOOL_CONTENT_BYTES + 1024 * 1024;
export const MAX_TOOL_TEXT_CHARS = 100;
export const MAX_TOOL_TARGET_CHARS = 1000;

export const FINDING_VERDICTS = Object.freeze([
  'confirmed',
  'false_positive',
  'needs_runtime',
  'needs_human',
  'inconclusive',
  'not_validated',
]);
export const FINDING_SOURCE_KINDS = Object.freeze(['scan_finding', 'tool_finding']);
export const FINDING_CLASSES = Object.freeze([
  'vulnerability',
  'missing_control',
  'insecure_configuration',
  'vulnerable_component',
]);
export const REQUIREMENT_STATUSES = Object.freeze(['pass', 'fail', 'not_applicable', 'not_tested']);
export const NOT_TESTED_REASONS = Object.freeze([
  'evidence_unverifiable',
  'not_assessed',
  'needs_runtime',
  'needs_human',
  'insufficient_evidence',
  'requires_review',
]);
export const JOB_STATUSES = Object.freeze(['pending', 'running', 'completed', 'failed', 'skipped']);
export const JOB_KINDS = Object.freeze(['plan', 'deterministic', 'model']);
export const REPORT_FORMATS = Object.freeze(['json', 'markdown']);

export const DEFAULT_ASSESSMENT_PAGE_SIZE = 20;
export const DEFAULT_ASSESSMENT_ITEM_PAGE_SIZE = 50;
export const MAX_ASSESSMENT_PAGE_SIZE = 200;

const POSITIVE_ID_PATTERN = /^[1-9]\d{0,18}$/;
const MAX_BIGINT = 9223372036854775807n;
const CHAPTER_PATTERN = /^V\d{1,2}$/;

function has(body, key) {
  return Object.prototype.hasOwnProperty.call(body, key);
}

// First present key among camelCase / snake_case spellings.
function pick(body, ...keys) {
  for (const key of keys) if (has(body, key)) return { present: true, value: body[key] };
  return { present: false, value: undefined };
}

/** Parse a positive bigint id (route param or body value); returns null when malformed. */
export function parsePositiveId(value) {
  let text;
  if (typeof value === 'number') text = Number.isSafeInteger(value) ? String(value) : '';
  else if (typeof value === 'bigint') text = value.toString();
  else if (typeof value === 'string') text = value.trim();
  else return null;
  if (!POSITIVE_ID_PATTERN.test(text)) return null;
  const parsed = BigInt(text);
  return parsed <= MAX_BIGINT ? parsed : null;
}

function boundedString(value, { field, label, max, required = false, errors }) {
  if (value === undefined || value === null) {
    if (required) errors.push({ field, message: `${label} is required.` });
    return null;
  }
  if (typeof value !== 'string') {
    errors.push({ field, message: `${label} must be a string.` });
    return null;
  }
  const text = value.trim();
  if (!text) {
    if (required) errors.push({ field, message: `${label} is required.` });
    return null;
  }
  if (text.length > max) {
    errors.push({ field, message: `${label} must be ${max} characters or fewer.` });
    return null;
  }
  return text;
}

function integerInRange(value, { field, label, min, max, errors }) {
  const number = typeof value === 'string' && /^\d{1,9}$/.test(value.trim()) ? Number(value.trim()) : value;
  if (!Number.isSafeInteger(number) || number < min || number > max) {
    errors.push({ field, message: `${label} must be an integer between ${min} and ${max}.` });
    return null;
  }
  return number;
}

/**
 * Validate a create request. Returns the normalized assessment fields; throws
 * ValidationError (422) listing every problem. Member scans and the ranker are
 * checked against the database by the route.
 */
export function validateAssessmentCreate(rawBody, { requireScanIds = true } = {}) {
  const body = rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody) ? rawBody : {};
  const errors = [];

  const name = boundedString(body.name, {
    field: 'name',
    label: 'Name',
    max: MAX_ASSESSMENT_NAME_CHARS,
    required: true,
    errors,
  });

  const scanIdsInput = pick(body, 'scanIds', 'scan_ids');
  const scanIds = [];
  if (!requireScanIds) {
    // The launch flow creates the member scans itself.
  } else if (!Array.isArray(scanIdsInput.value)) {
    errors.push({ field: 'scanIds', message: 'scanIds must be an array of scan ids.' });
  } else if (scanIdsInput.value.length < MIN_MEMBER_SCANS || scanIdsInput.value.length > MAX_MEMBER_SCANS) {
    errors.push({
      field: 'scanIds',
      message: `An assessment needs between ${MIN_MEMBER_SCANS} and ${MAX_MEMBER_SCANS} scans.`,
    });
  } else {
    const seen = new Set();
    scanIdsInput.value.forEach((value, index) => {
      const id = parsePositiveId(value);
      if (id === null) {
        errors.push({ field: `scanIds[${index}]`, message: 'Scan ids must be positive integers.' });
      } else if (seen.has(id)) {
        errors.push({ field: `scanIds[${index}]`, message: 'Each scan may be listed once.' });
      } else {
        seen.add(id);
        scanIds.push(id);
      }
    });
    scanIds.sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
  }

  const levelInput = pick(body, 'asvsLevel', 'asvs_level');
  const asvsLevel = levelInput.present
    ? integerInRange(levelInput.value, { field: 'asvsLevel', label: 'ASVS level', min: 1, max: 3, errors })
    : DEFAULT_ASVS_LEVEL;

  const rankerInput = pick(body, 'severityRankerId', 'severity_ranker_id');
  let severityRankerId = null;
  if (rankerInput.present && rankerInput.value !== null && rankerInput.value !== '') {
    severityRankerId = parsePositiveId(rankerInput.value);
    if (severityRankerId === null) {
      errors.push({ field: 'severityRankerId', message: 'Severity ranker id must be a positive integer.' });
    }
  }

  const limitInput = pick(body, 'jobLimit', 'job_limit');
  const jobLimit =
    limitInput.present && limitInput.value !== null
      ? integerInRange(limitInput.value, {
          field: 'jobLimit',
          label: 'Job limit',
          min: 1,
          max: MAX_ASSESSMENT_JOB_LIMIT,
          errors,
        })
      : DEFAULT_ASSESSMENT_JOB_LIMIT;

  const stages = Object.fromEntries(STAGE_TOGGLES.map((stage) => [stage, true]));
  const stagesInput = pick(body, 'stages');
  if (stagesInput.present && stagesInput.value !== null) {
    const value = stagesInput.value;
    if (typeof value !== 'object' || Array.isArray(value)) {
      errors.push({ field: 'stages', message: `stages must be an object with boolean ${STAGE_TOGGLES.join(', ')}.` });
    } else {
      for (const [key, enabled] of Object.entries(value)) {
        if (!STAGE_TOGGLES.includes(key)) {
          errors.push({ field: `stages.${key}`, message: `Unknown stage toggle; use ${STAGE_TOGGLES.join(', ')}.` });
        } else if (typeof enabled !== 'boolean') {
          errors.push({ field: `stages.${key}`, message: 'Stage toggles must be true or false.' });
        } else {
          stages[key] = enabled;
        }
      }
    }
  }

  const contextInput = pick(body, 'deploymentContext', 'deployment_context');
  let deploymentContext = '';
  if (contextInput.present && contextInput.value !== null) {
    if (typeof contextInput.value !== 'string') {
      errors.push({ field: 'deploymentContext', message: 'Deployment context must be a string.' });
    } else if (contextInput.value.length > MAX_DEPLOYMENT_CONTEXT_CHARS) {
      errors.push({
        field: 'deploymentContext',
        message: `Deployment context must be ${MAX_DEPLOYMENT_CONTEXT_CHARS} characters or fewer.`,
      });
    } else {
      deploymentContext = contextInput.value.replaceAll('\u0000', '').trim();
    }
  }

  const attackerInput = pick(body, 'attackerModel', 'attacker_model');
  let attackerModel = '';
  if (attackerInput.present && attackerInput.value !== null) {
    if (typeof attackerInput.value !== 'string') {
      errors.push({ field: 'attackerModel', message: 'Attacker model must be a string.' });
    } else if (attackerInput.value.length > MAX_ATTACKER_MODEL_CHARS) {
      errors.push({
        field: 'attackerModel',
        message: `Attacker model must be ${MAX_ATTACKER_MODEL_CHARS} characters or fewer.`,
      });
    } else {
      attackerModel = attackerInput.value.replaceAll('\u0000', '').trim();
    }
  }

  const autoStartInput = pick(body, 'autoStart', 'auto_start');
  let autoStart = true;
  if (autoStartInput.present && autoStartInput.value !== null) {
    if (typeof autoStartInput.value !== 'boolean') {
      errors.push({ field: 'autoStart', message: 'autoStart must be true or false.' });
    } else {
      autoStart = autoStartInput.value;
    }
  }

  let selection = null;
  try {
    selection = validateModelSelection(body);
  } catch (error) {
    if (!(error instanceof ValidationError)) throw error;
    errors.push(...error.errors);
  }

  // Codex cyber access program: parsed with the same rules as a scan's. The
  // route checks it against the model catalog before the assessment is stored.
  let codexAccessProgram = null;
  try {
    codexAccessProgram = validateCodexAccessProgram(body);
  } catch (error) {
    if (!(error instanceof ValidationError)) throw error;
    errors.push(...error.errors.map((entry) => ({ ...entry, field: 'codexAccessProgram' })));
  }

  if (errors.length) throw new ValidationError(errors);
  return {
    name,
    scanIds,
    asvsLevel,
    severityRankerId,
    autoStart,
    selection,
    codexAccessProgram,
    configuration: {
      stages,
      job_limit: jobLimit,
      severity_ranker_id: severityRankerId === null ? null : severityRankerId.toString(),
      deployment_context: deploymentContext,
      ...(codexAccessProgram ? { [CODEX_ACCESS_PROGRAM_KEY]: codexAccessProgram } : {}),
      attacker_model: attackerModel,
    },
  };
}

/**
 * Check the member scans loaded for the requested ids: all exist, all are
 * completed, and all share one repository and commit. Returns {repoFull, commitSha}.
 *
 * Local snapshots all carry the commit LOCAL_SNAPSHOT; the commit they were exported
 * from is declared in configuration.source_revision.commit (load `configuration` with
 * the scans). Local member scans must agree on it: differing declared commits, or a
 * mix of scans with and without one, are rejected. Local scans that all lack it are
 * accepted; the report then states that the revision was not recorded.
 */
export function checkMemberScans(requestedIds, scans, { requireCompleted = true } = {}) {
  const byId = new Map(scans.map((scan) => [BigInt(scan.id), scan]));
  const missing = requestedIds.filter((id) => !byId.has(id));
  if (missing.length) {
    throw new ValidationError([{ field: 'scanIds', message: `Scan(s) not found: ${missing.join(', ')}.` }]);
  }
  const notCompleted = requestedIds.filter((id) => byId.get(id).status !== 'completed');
  if (requireCompleted && notCompleted.length) {
    throw new ValidationError([
      { field: 'scanIds', message: `Only completed scans can be assessed; not completed: ${notCompleted.join(', ')}.` },
    ]);
  }
  const targets = new Set(requestedIds.map((id) => `${byId.get(id).repoFull}\u0000${byId.get(id).commitSha}`));
  if (targets.size > 1) {
    throw new ValidationError([{ field: 'scanIds', message: 'All scans must target the same repository and commit.' }]);
  }
  const first = byId.get(requestedIds[0]);
  if (first.commitSha === LOCAL_SNAPSHOT_REVISION) checkDeclaredRevisions(requestedIds, byId);
  else if (!isFullCommitSha(first.commitSha)) {
    // A branch, tag or HEAD is resolved by the engine separately for every scan, so the
    // scans may have analysed different commits. Only scans pinned to one commit are combined.
    throw new ValidationError([
      {
        field: 'scanIds',
        message:
          `The scans target the unresolved revision "${first.commitSha}", so they may have analysed different ` +
          'commits. Assess scans pinned to a full commit SHA (New assessment pins one commit for every scan).',
      },
    ]);
  }
  return { repoFull: first.repoFull, commitSha: first.commitSha };
}

function sameDeclaredCommit(a, b) {
  return a.startsWith(b) || b.startsWith(a);
}

function checkDeclaredRevisions(requestedIds, byId) {
  const declared = requestedIds.map((id) => [id, scanSourceRevision(byId.get(id).configuration)?.commit ?? null]);
  const withCommit = declared.filter(([, commit]) => commit);
  if (!withCommit.length) return;
  const without = declared.filter(([, commit]) => !commit).map(([id]) => id);
  if (without.length) {
    throw new ValidationError([
      {
        field: 'scanIds',
        message:
          'Local snapshot scans must all declare the commit they were exported from (configuration.source_revision) ' +
          `or none of them; no declared commit: ${without.join(', ')}.`,
      },
    ]);
  }
  const [, reference] = withCommit[0];
  const differing = withCommit.filter(([, commit]) => !sameDeclaredCommit(commit, reference)).map(([id]) => id);
  if (differing.length) {
    throw new ValidationError([
      {
        field: 'scanIds',
        message:
          'All local snapshot scans must declare the same source commit (configuration.source_revision.commit); ' +
          `scan(s) ${differing.join(', ')} declare a different commit than scan ${withCommit[0][0]}.`,
      },
    ]);
  }
}

export function initialAssessmentStatus(autoStart) {
  return autoStart ? 'pending' : 'stopped';
}

/** Validate a PATCH body: {status}. Returns the requested status. */
export function validateAssessmentPatch(rawBody) {
  const body = rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody) ? rawBody : {};
  const unknown = Object.keys(body).filter((key) => key !== 'status');
  const errors = unknown.map((key) => ({ field: key, message: 'Only status can be changed.' }));
  if (!ASSESSMENT_STATUSES.includes(body.status)) {
    errors.push({ field: 'status', message: `Status must be one of: ${ASSESSMENT_STATUSES.join(', ')}.` });
  }
  if (errors.length) throw new ValidationError(errors);
  return body.status;
}

export function assessmentTransitionAllowed(current, requested) {
  return current === requested || Boolean(ASSESSMENT_TRANSITIONS[current]?.includes(requested));
}

// ---------------------------------------------------------------------------
// Tool runs
// ---------------------------------------------------------------------------

export class ToolContentTooLargeError extends Error {
  constructor() {
    super(`Tool output (content) must be at most ${MAX_TOOL_CONTENT_BYTES} bytes (10 MiB).`);
    this.name = 'ToolContentTooLargeError';
  }
}

/**
 * Validate a tool-run upload. Returns normalized fields, the parsed content and
 * the sha256 and size of the content exactly as uploaded. Error messages never
 * echo the content.
 */
export function validateToolRunInput(rawBody) {
  const body = rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody) ? rawBody : {};
  const errors = [];
  const toolName = boundedString(pick(body, 'toolName', 'tool_name').value, {
    field: 'toolName',
    label: 'Tool name',
    max: MAX_TOOL_TEXT_CHARS,
    required: true,
    errors,
  });
  const toolVersion = boundedString(pick(body, 'toolVersion', 'tool_version').value, {
    field: 'toolVersion',
    label: 'Tool version',
    max: MAX_TOOL_TEXT_CHARS,
    errors,
  });
  const formatValue = pick(body, 'format', 'inputFormat', 'input_format').value;
  const inputFormat = typeof formatValue === 'string' ? formatValue.trim().toLowerCase() : '';
  if (!TOOL_INPUT_FORMATS.includes(inputFormat)) {
    errors.push({ field: 'format', message: `Format must be one of: ${TOOL_INPUT_FORMATS.join(', ')}.` });
  }
  const categoryValue = pick(body, 'category').value;
  let category = null;
  if (categoryValue !== undefined && categoryValue !== null && categoryValue !== '') {
    category = typeof categoryValue === 'string' ? categoryValue.trim().toLowerCase() : '';
    if (!TOOL_CATEGORIES.includes(category)) {
      errors.push({ field: 'category', message: `Category must be one of: ${TOOL_CATEGORIES.join(', ')}.` });
    }
  } else if (TOOL_INPUT_FORMATS.includes(inputFormat)) {
    category = DEFAULT_TOOL_CATEGORY[inputFormat];
  }
  const targetDescription = boundedString(pick(body, 'target', 'targetDescription', 'target_description').value, {
    field: 'target',
    label: 'Target',
    max: MAX_TOOL_TARGET_CHARS,
    errors,
  });

  const content = pick(body, 'content').value;
  let rawText = null;
  let parsed;
  if (typeof content === 'string') {
    rawText = content;
  } else if (content !== null && typeof content === 'object') {
    rawText = JSON.stringify(content);
    parsed = content;
  } else {
    errors.push({ field: 'content', message: 'content must be the tool output as JSON (an object, array or string).' });
  }
  if (rawText !== null && Buffer.byteLength(rawText, 'utf8') > MAX_TOOL_CONTENT_BYTES) {
    throw new ToolContentTooLargeError();
  }
  if (rawText !== null && parsed === undefined) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      // Never echo the parser message: it quotes the content.
      errors.push({ field: 'content', message: 'content is not valid JSON.' });
    }
  }
  if (parsed !== undefined && !errors.length) {
    const shapeError = toolContentShapeError(inputFormat, parsed);
    if (shapeError) errors.push({ field: 'content', message: shapeError });
  }
  if (errors.length) throw new ValidationError(errors);
  return {
    toolName,
    toolVersion,
    category,
    inputFormat,
    targetDescription,
    content: parsed,
    rawBytes: Buffer.byteLength(rawText, 'utf8'),
    rawSha256: createHash('sha256').update(rawText, 'utf8').digest('hex'),
  };
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** A quick structural check so obviously wrong uploads fail at the API; the engine parses fully. */
export function toolContentShapeError(inputFormat, content) {
  switch (inputFormat) {
    case 'sarif':
      return isObject(content) && Array.isArray(content.runs) ? null : 'SARIF content must have a runs array.';
    case 'cyclonedx':
      return isObject(content) && content.bomFormat === 'CycloneDX'
        ? null
        : 'CycloneDX content must have bomFormat "CycloneDX".';
    case 'osv-scanner':
      return isObject(content) && Array.isArray(content.results)
        ? null
        : 'OSV-Scanner content must have a results array.';
    case 'gitleaks':
      return Array.isArray(content) || (isObject(content) && Array.isArray(content.findings))
        ? null
        : 'gitleaks content must be a JSON array of findings.';
    case 'trivy':
      return isObject(content) &&
        ['Results', 'SchemaVersion', 'ArtifactName'].some((key) => has(content, key)) &&
        (content.Results === undefined || content.Results === null || Array.isArray(content.Results))
        ? null
        : 'Trivy content must be a Trivy JSON report (SchemaVersion, ArtifactName, Results).';
    case 'npm-audit':
      return isObject(content) && content.auditReportVersion === 2 && isObject(content.vulnerabilities)
        ? null
        : 'npm audit content must be `npm audit --json` output with auditReportVersion 2.';
    case 'semgrep':
      return isObject(content) && Array.isArray(content.results)
        ? null
        : 'Semgrep content must be `semgrep --json` output with a results array.';
    case 'dotnet-vulnerable':
      return isObject(content) && Array.isArray(content.projects)
        ? null
        : 'dotnet list package content must be `--format json` output with a projects array.';
    case 'checkov':
      return (Array.isArray(content) && content.every((item) => isObject(item) && has(item, 'check_type'))) ||
        (isObject(content) && has(content, 'check_type') && isObject(content.results))
        ? null
        : 'Checkov content must be `checkov -o json` output (check_type and results).';
    default:
      return 'Unsupported format.';
  }
}

// Secret-bearing fields, mirrored from the engine's tool_imports.sanitize_tool_raw.
const GITLEAKS_SECRET_KEYS = new Set(['Secret', 'Match', 'Line', 'Message', 'Author', 'Email']);
const TRIVY_SECRET_KEYS = new Set(['Match', 'Code']);
const SARIF_ALWAYS_DROP = new Set(['snippet', 'contextRegion']);
const SARIF_SECRET_DROP = new Set(['partialFingerprints', 'fingerprints', 'fixes']);
export const REDACTED = '[REDACTED]';
const SECRET_MESSAGE = 'Secret detection result; message removed at import.';
const MASK_PREFIX = 4;

function collectStrings(value, sink) {
  if (typeof value === 'string') {
    const text = value.trim();
    if (text.length >= MASK_PREFIX) sink.add(text);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, sink);
  } else if (isObject(value)) {
    for (const item of Object.values(value)) collectStrings(item, sink);
  }
}

function dropKeys(value, keys, removed) {
  if (Array.isArray(value)) return value.map((item) => dropKeys(item, keys, removed));
  if (!isObject(value)) return value;
  const out = {};
  for (const [key, item] of Object.entries(value)) {
    if (keys.has(key)) {
      collectStrings(item, removed);
      continue;
    }
    out[key] = dropKeys(item, keys, removed);
  }
  return out;
}

function dropSarifSecretMessages(value, removed) {
  if (Array.isArray(value)) return value.map((item) => dropSarifSecretMessages(item, removed));
  if (!isObject(value)) return value;
  const out = {};
  for (const [key, item] of Object.entries(value)) {
    if (key === 'message' && isObject(item)) {
      collectStrings(item, removed);
      out[key] = { text: SECRET_MESSAGE };
      continue;
    }
    out[key] = dropSarifSecretMessages(item, removed);
  }
  return out;
}

// Semgrep and Checkov: code-bearing fields, mirrored from the engine (tool_imports.py).
const SEMGREP_CODE_KEYS = new Set([
  'lines',
  'metavars',
  'dataflow_trace',
  'fix',
  'fix_regex',
  'fixed_lines',
  'rendered_fix',
  'extra_extra',
]);
const SEMGREP_SECRET_KEYS = new Set(['message', 'fingerprint', 'secret_hash', 'validation_state', 'historical_info']);
const SEMGREP_COLLECTED_KEYS = ['lines', 'message', 'metavars', 'fix', 'fixed_lines', 'rendered_fix'];
const SEMGREP_ERROR_DROP = new Set(['message', 'long_msg', 'short_msg', 'spans', 'help']);
const SEMGREP_SECRET_RULE = /secret|hard-?coded|password|passwd|credential|api-?key|private-?key|token/i;
const SECRET_CWES = new Set(['CWE-798', 'CWE-259', 'CWE-321']);
const CHECKOV_CODE_KEYS = new Set(['code_block', 'fixed_definition', 'evaluations', 'entity_tags', 'connected_node']);
const CHECKOV_SECRET_KEYS = new Set(['details', 'resource', 'resource_address', 'bc_check_id']);

function semgrepCwes(metadata) {
  const values = Array.isArray(metadata.cwe) ? metadata.cwe : [metadata.cwe];
  return values.flatMap((value) => {
    const match = /(?:^|[^0-9])(?:cwe[-_ ]?)?0*(\d{1,5})(?!\d)/i.exec(typeof value === 'string' ? value : '');
    return match ? [`CWE-${Number(match[1])}`] : [];
  });
}

function semgrepSecretLike(result, category) {
  if (category === 'secrets') return true;
  const extra = isObject(result.extra) ? result.extra : {};
  const metadata = isObject(extra.metadata) ? extra.metadata : {};
  const subcategory = Array.isArray(metadata.subcategory) ? metadata.subcategory : [metadata.subcategory];
  if (String(metadata.category || '').toLowerCase() === 'secrets') return true;
  if (subcategory.some((item) => ['secrets', 'secret'].includes(String(item || '').toLowerCase()))) return true;
  if (SEMGREP_SECRET_RULE.test(String(result.check_id || ''))) return true;
  return semgrepCwes(metadata).some((cwe) => SECRET_CWES.has(cwe));
}

function sanitizeSemgrep(raw, category, removed) {
  if (!isObject(raw)) return raw;
  const out = { ...raw };
  if (Array.isArray(raw.results)) {
    out.results = raw.results.map((result) => {
      if (!isObject(result) || !isObject(result.extra)) return result;
      const secretLike = semgrepSecretLike(result, category);
      if (secretLike) {
        for (const key of SEMGREP_COLLECTED_KEYS) {
          if (key in result.extra) collectStrings(result.extra[key], removed);
        }
      }
      const keys = secretLike ? new Set([...SEMGREP_CODE_KEYS, ...SEMGREP_SECRET_KEYS]) : SEMGREP_CODE_KEYS;
      const extra = dropKeys(result.extra, keys, new Set());
      if (secretLike) extra.message = SECRET_MESSAGE;
      return { ...result, extra };
    });
  }
  if (Array.isArray(raw.errors)) {
    out.errors = raw.errors.map((error) => (isObject(error) ? dropKeys(error, SEMGREP_ERROR_DROP, new Set()) : error));
  }
  // Semgrep's placeholder for fields that need a login is not a secret.
  removed.delete('requires login');
  return out;
}

function sanitizeCheckov(raw, removed) {
  const cleanReport = (report) => {
    if (!isObject(report) || !isObject(report.results)) return report;
    const secrets = String(report.check_type || '').toLowerCase() === 'secrets';
    const results = {};
    for (const [bucket, records] of Object.entries(report.results)) {
      if (!Array.isArray(records)) {
        results[bucket] = records;
        continue;
      }
      results[bucket] = records.map((record) => {
        if (!isObject(record)) return record;
        if (secrets) {
          for (const key of [...CHECKOV_CODE_KEYS, ...CHECKOV_SECRET_KEYS]) {
            if (key in record) collectStrings(record[key], removed);
          }
        }
        const keys = secrets ? new Set([...CHECKOV_CODE_KEYS, ...CHECKOV_SECRET_KEYS]) : CHECKOV_CODE_KEYS;
        const row = dropKeys(record, keys, new Set());
        // The resource of a secrets check embeds a hash of the secret.
        if (secrets) row.resource = '';
        return row;
      });
    }
    return { ...report, results };
  };
  return Array.isArray(raw) ? raw.map(cleanReport) : cleanReport(raw);
}

/**
 * A function that redacts every occurrence of any of `secrets` in a string.
 * Secrets are bucketed by their first characters so the scan stays linear in
 * the text length even with many removed values; overlapping occurrences are
 * redacted as one span.
 */
export function secretMasker(secrets) {
  const buckets = new Map();
  for (const secret of [...secrets].filter((item) => item.length >= MASK_PREFIX).sort((a, b) => b.length - a.length)) {
    const prefix = secret.slice(0, MASK_PREFIX);
    if (!buckets.has(prefix)) buckets.set(prefix, []);
    buckets.get(prefix).push(secret);
  }
  return (text) => {
    if (typeof text !== 'string' || !buckets.size || text.length < MASK_PREFIX) return text;
    const parts = [];
    let last = 0;
    let spanStart = -1;
    let spanEnd = -1;
    for (let index = 0; index + MASK_PREFIX <= text.length; index += 1) {
      const bucket = buckets.get(text.slice(index, index + MASK_PREFIX));
      if (!bucket) continue;
      const match = bucket.find((secret) => text.startsWith(secret, index));
      if (!match) continue;
      const end = index + match.length;
      if (spanStart >= 0 && index <= spanEnd) {
        spanEnd = Math.max(spanEnd, end);
      } else {
        if (spanStart >= 0) {
          parts.push(text.slice(last, spanStart), REDACTED);
          last = spanEnd;
        }
        spanStart = index;
        spanEnd = end;
      }
    }
    if (spanStart < 0) return text;
    parts.push(text.slice(last, spanStart), REDACTED, text.slice(spanEnd));
    return parts.join('');
  };
}

function maskDeep(value, mask) {
  if (typeof value === 'string') return mask(value);
  if (Array.isArray(value)) return value.map((item) => maskDeep(item, mask));
  if (isObject(value))
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, maskDeep(item, mask)]));
  return value;
}

/**
 * Remove secret-bearing fields from a tool output before it is stored, and
 * redact any removed value that also appears elsewhere. Never mutates `raw`.
 * Returns { sanitized, removedCount }.
 */
export function sanitizeToolRaw(inputFormat, raw, { category = null } = {}) {
  const removed = new Set();
  let value = raw;
  if (inputFormat === 'gitleaks') {
    value = dropKeys(value, GITLEAKS_SECRET_KEYS, removed);
  } else if (inputFormat === 'trivy') {
    value = dropKeys(value, TRIVY_SECRET_KEYS, removed);
  } else if (inputFormat === 'semgrep') {
    value = sanitizeSemgrep(value, category, removed);
  } else if (inputFormat === 'checkov') {
    value = sanitizeCheckov(value, removed);
  } else if (inputFormat === 'sarif') {
    value = dropKeys(value, SARIF_ALWAYS_DROP, new Set());
    if (category === 'secrets') {
      value = dropKeys(value, SARIF_SECRET_DROP, removed);
      value = dropSarifSecretMessages(value, removed);
    }
  }
  removed.delete(REDACTED);
  removed.delete(SECRET_MESSAGE);
  return { sanitized: removed.size ? maskDeep(value, secretMasker(removed)) : value, removedCount: removed.size };
}

// ---------------------------------------------------------------------------
// Query parsing
// ---------------------------------------------------------------------------

function queryValue(value) {
  if (value === undefined) return undefined;
  if (typeof value !== 'string') return null;
  const text = value.trim();
  return text === '' ? undefined : text;
}

function queryPositiveInteger(value) {
  const text = queryValue(value);
  if (text === undefined) return undefined;
  if (text === null || !/^\d{1,9}$/.test(text)) return null;
  const number = Number(text);
  return number > 0 ? number : null;
}

export function parsePagination(query = {}, { defaultPageSize = DEFAULT_ASSESSMENT_ITEM_PAGE_SIZE } = {}) {
  const errors = [];
  const page = queryPositiveInteger(query.page);
  const pageSize = queryPositiveInteger(query.pageSize);
  if (page === null) errors.push({ field: 'page', message: 'Page must be a positive integer.' });
  if (pageSize === null || (pageSize !== undefined && pageSize > MAX_ASSESSMENT_PAGE_SIZE)) {
    errors.push({ field: 'pageSize', message: `Page size must be between 1 and ${MAX_ASSESSMENT_PAGE_SIZE}.` });
  }
  if (errors.length) throw new ValidationError(errors);
  const resolvedPage = page ?? 1;
  const resolvedPageSize = pageSize ?? defaultPageSize;
  return { page: resolvedPage, pageSize: resolvedPageSize, skip: (resolvedPage - 1) * resolvedPageSize };
}

export function pageEnvelope(items, totalItems, pagination) {
  return {
    items,
    page: pagination.page,
    pageSize: pagination.pageSize,
    totalItems,
    totalPages: Math.max(1, Math.ceil(totalItems / pagination.pageSize)),
  };
}

function enumFilter(query, key, allowed, errors, label) {
  const value = queryValue(query[key]);
  if (value === undefined) return undefined;
  if (value === null || !allowed.includes(value)) {
    errors.push({ field: key, message: `${label} must be one of: ${allowed.join(', ')}.` });
    return undefined;
  }
  return value;
}

function booleanFilter(query, key, errors) {
  const value = queryValue(query[key]);
  if (value === undefined) return false;
  if (['1', 'true'].includes(value)) return true;
  if (['0', 'false'].includes(value)) return false;
  errors.push({ field: key, message: `${key} must be true or false.` });
  return false;
}

export function parseAssessmentListQuery(query = {}) {
  const errors = [];
  const status = enumFilter(query, 'status', ASSESSMENT_STATUSES, errors, 'Status');
  if (errors.length) throw new ValidationError(errors);
  return { status, pagination: parsePagination(query, { defaultPageSize: DEFAULT_ASSESSMENT_PAGE_SIZE }) };
}

/** Findings filters -> Prisma where clause (canonical findings only unless includeDuplicates). */
export function parseFindingQuery(assessmentId, query = {}) {
  const errors = [];
  const verdict = enumFilter(query, 'verdict', FINDING_VERDICTS, errors, 'Verdict');
  const sourceKind = enumFilter(query, 'sourceKind', FINDING_SOURCE_KINDS, errors, 'Source kind');
  const findingClass = enumFilter(query, 'findingClass', FINDING_CLASSES, errors, 'Finding class');
  const includeDuplicates = booleanFilter(query, 'includeDuplicates', errors);
  if (errors.length) throw new ValidationError(errors);
  const where = { assessmentId };
  if (!includeDuplicates) where.isCanonical = { not: false };
  if (verdict === 'not_validated') where.validationVerdict = null;
  else if (verdict) where.validationVerdict = verdict;
  if (sourceKind) where.sourceKind = sourceKind;
  if (findingClass) where.findingClass = findingClass;
  return { where, pagination: parsePagination(query) };
}

export function parseRequirementQuery(query = {}) {
  const errors = [];
  const status = enumFilter(query, 'status', REQUIREMENT_STATUSES, errors, 'Status');
  const reason = enumFilter(query, 'reason', NOT_TESTED_REASONS, errors, 'Reason');
  const chapter = queryValue(query.chapter);
  if (chapter === null || (chapter !== undefined && !CHAPTER_PATTERN.test(chapter))) {
    errors.push({ field: 'chapter', message: 'Chapter must look like V1 or V14.' });
  }
  if (errors.length) throw new ValidationError(errors);
  return { status, reason, chapter, pagination: parsePagination(query) };
}

export function parseJobQuery(assessmentId, query = {}) {
  const errors = [];
  const stage = enumFilter(query, 'stage', ASSESSMENT_STAGES.slice(0, -1), errors, 'Stage');
  const status = enumFilter(query, 'status', JOB_STATUSES, errors, 'Status');
  const kind = enumFilter(query, 'kind', JOB_KINDS, errors, 'Kind');
  if (errors.length) throw new ValidationError(errors);
  return {
    where: { assessmentId, ...(stage ? { stage } : {}), ...(status ? { status } : {}), ...(kind ? { kind } : {}) },
    pagination: parsePagination(query),
  };
}

export function parseReportFormat(query = {}) {
  const value = queryValue(query.format);
  if (value === undefined) return 'json';
  if (value === null || !REPORT_FORMATS.includes(value)) {
    throw new ValidationError([{ field: 'format', message: `Format must be one of: ${REPORT_FORMATS.join(', ')}.` }]);
  }
  return value;
}

/** Natural order for ASVS identifiers (V1.10.1 after V1.9.3). */
export function compareRequirementIds(left, right) {
  const a = String(left).replace(/^V/i, '').split('.').map(Number);
  const b = String(right).replace(/^V/i, '').split('.').map(Number);
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const difference = (a[index] ?? -1) - (b[index] ?? -1);
    if (difference) return difference;
  }
  return 0;
}

export function filterAndSortRequirements(rows, { status, reason, chapter } = {}) {
  return rows
    .filter(
      (row) =>
        (!status || row.status === status) &&
        (!reason || row.reason === reason) &&
        (!chapter || row.chapterId === chapter)
    )
    .sort((left, right) => compareRequirementIds(left.requirementId, right.requirementId));
}

// ---------------------------------------------------------------------------
// Serialization (ids as strings, camelCase)
// ---------------------------------------------------------------------------

function idString(value) {
  return value === null || value === undefined ? null : value.toString();
}

function plainObject(value) {
  return isObject(value) ? value : {};
}

export function configurationView(configuration) {
  const value = plainObject(configuration);
  const stages = plainObject(value.stages);
  return {
    stages: Object.fromEntries(STAGE_TOGGLES.map((stage) => [stage, stages[stage] !== false])),
    jobLimit: Number.isSafeInteger(value.job_limit) ? value.job_limit : DEFAULT_ASSESSMENT_JOB_LIMIT,
    severityRankerId: value.severity_ranker_id == null ? null : String(value.severity_ranker_id),
    deploymentContext: typeof value.deployment_context === 'string' ? value.deployment_context : '',
    codexAccessProgram: storedCodexAccessProgram(value),
    attackerModel: typeof value.attacker_model === 'string' ? value.attacker_model : '',
    launch: launchView(value),
    // Refresh rounds (see assessmentRefresh.js): request, state and the job limit they ran under.
    refreshes: Array.isArray(value.refreshes) ? value.refreshes.filter(isObject) : [],
  };
}

// Part of a job error the engine writes when the provider blocked the job
// under its cyber-safety policy; such jobs stay failed when the assessment is resumed.
export const CYBER_SAFETY_BLOCK_MARKER = 'Diagnostic: cyber_safety_blocked';

export function serializeAssessment(row, extras = {}) {
  return {
    id: idString(row.id),
    name: row.name,
    repoFull: row.repoFull,
    commitSha: row.commitSha ?? null,
    status: row.status,
    stage: row.stage,
    scanIds: (row.scanIds || []).map(idString),
    asvsLevel: row.asvsLevel,
    configuration: configurationView(row.configuration),
    modelProvider: row.modelProvider ?? null,
    model: row.model ?? null,
    harness: row.harness ?? null,
    thinkingEffort: row.thinkingEffort ?? null,
    error: row.error ?? null,
    hasReport: row.report !== null && row.report !== undefined,
    createdAt: row.createdAt ?? null,
    updatedAt: row.updatedAt ?? null,
    startedAt: row.startedAt ?? null,
    completedAt: row.completedAt ?? null,
    ...extras,
  };
}

export function serializeToolRun(row) {
  return {
    id: idString(row.id),
    assessmentId: idString(row.assessmentId),
    toolName: row.toolName,
    toolVersion: row.toolVersion ?? null,
    category: row.category,
    inputFormat: row.inputFormat,
    targetDescription: row.targetDescription ?? null,
    rawSha256: row.rawSha256,
    rawBytes: row.rawBytes ?? 0,
    status: row.status,
    error: row.error ?? null,
    findingCount: row.findingCount ?? 0,
    summary: plainObject(row.summary),
    createdAt: row.createdAt ?? null,
  };
}

export function serializeFinding(row) {
  return {
    id: idString(row.id),
    assessmentId: idString(row.assessmentId),
    sourceKind: row.sourceKind,
    sourceScanId: idString(row.sourceScanId),
    sourceVulnerabilityId: idString(row.sourceVulnerabilityId),
    sourceWorkflowId: idString(row.sourceWorkflowId),
    sourceWorkflowName: row.sourceWorkflowName ?? null,
    sourceToolRunId: idString(row.sourceToolRunId),
    finding: plainObject(row.finding),
    fingerprint: row.fingerprint ?? null,
    clusterId: row.clusterId ?? null,
    isCanonical: row.isCanonical ?? null,
    canonicalId: idString(row.canonicalId),
    dedupeMethod: row.dedupeMethod ?? null,
    dedupeReason: row.dedupeReason ?? null,
    dedupeDetails: isObject(row.dedupeDetails) ? row.dedupeDetails : null,
    validationVerdict: row.validationVerdict ?? null,
    validation: isObject(row.validation) ? row.validation : null,
    cwe: row.cwe ?? null,
    cweStatus: row.cweStatus ?? null,
    asvsRequirements: row.asvsRequirements || [],
    findingClass: row.findingClass ?? null,
    impactLevel: row.impactLevel ?? null,
    rank: row.rank ?? null,
    severity: isObject(row.severity) ? row.severity : null,
    createdAt: row.createdAt ?? null,
    updatedAt: row.updatedAt ?? null,
  };
}

export function serializeRequirement(row) {
  const details = plainObject(row.details);
  return {
    requirementId: row.requirementId,
    sectionId: row.sectionId ?? null,
    chapterId: row.chapterId ?? null,
    level: row.level ?? null,
    status: row.status,
    reason: row.reason ?? null,
    verificationMethod: row.verificationMethod ?? null,
    verificationMethodSource: details.method_source ?? null,
    linkPolicy: details.link_policy ?? null,
    needsRuntime: Boolean(row.needsRuntime),
    needsHuman: Boolean(row.needsHuman),
    needsHumanSources: Array.isArray(details.needs_human_sources) ? details.needs_human_sources : [],
    modelStatus: details.model_status ?? null,
    mappingConflicts: Array.isArray(details.mapping_conflicts)
      ? details.mapping_conflicts.filter(isObject).map((item) => ({
          findingId: item.finding_id == null ? null : idString(item.finding_id),
          verdict: item.verdict ?? null,
          cwe: item.cwe ?? null,
          mapping: item.mapping ?? null,
        }))
      : [],
    evidence: Array.isArray(row.evidence) ? row.evidence : [],
    findingIds: (row.findingIds || []).map(idString),
    rationale: row.rationale ?? null,
    decidedBy: row.decidedBy,
    updatedAt: row.updatedAt ?? null,
  };
}

export function serializeJob(row, { detail = false } = {}) {
  const job = {
    id: idString(row.id),
    assessmentId: idString(row.assessmentId),
    stage: row.stage,
    targetKey: row.targetKey,
    kind: row.kind,
    target: plainObject(row.target),
    status: row.status,
    attempts: row.attempts ?? 0,
    availableAt: row.availableAt ?? null,
    rateLimitDeferrals: row.rateLimitDeferrals ?? 0,
    promptSha256: row.promptSha256 ?? null,
    error: row.error ?? null,
    rawTokenUsage: isObject(row.rawTokenUsage) ? row.rawTokenUsage : null,
    runTimeMs: row.runTimeMs === null || row.runTimeMs === undefined ? null : Number(row.runTimeMs),
    model: row.model ?? null,
    harness: row.harness ?? null,
    startedAt: row.startedAt ?? null,
    finishedAt: row.finishedAt ?? null,
    createdAt: row.createdAt ?? null,
    updatedAt: row.updatedAt ?? null,
  };
  if (detail) {
    job.promptFilled = row.promptFilled ?? null;
    job.outputJson = row.outputJson ?? null;
  }
  return job;
}

/** Summaries for GET /:id from Prisma groupBy results. */
export function assessmentCounts({ findingGroups = [], requirementGroups = [], jobGroups = [] } = {}) {
  const findings = { total: 0, canonical: 0, byVerdict: {} };
  for (const group of findingGroups) {
    const count = group._count?._all ?? 0;
    findings.total += count;
    if (group.isCanonical !== false) {
      findings.canonical += count;
      const verdict = group.validationVerdict ?? 'not_validated';
      findings.byVerdict[verdict] = (findings.byVerdict[verdict] ?? 0) + count;
    }
  }
  const requirements = Object.fromEntries(REQUIREMENT_STATUSES.map((status) => [status, 0]));
  let requirementTotal = 0;
  for (const group of requirementGroups) {
    const count = group._count?._all ?? 0;
    requirementTotal += count;
    if (group.status in requirements) requirements[group.status] += count;
  }
  const stages = new Map();
  for (const group of jobGroups) {
    if (group.kind === 'plan') continue;
    const stats = stages.get(group.stage) ?? {
      stage: group.stage,
      jobs: 0,
      modelJobs: 0,
      byStatus: {},
      attempts: 0,
      runTimeMs: 0,
    };
    const count = group._count?._all ?? 0;
    stats.jobs += count;
    if (group.kind === 'model') stats.modelJobs += count;
    stats.byStatus[group.status] = (stats.byStatus[group.status] ?? 0) + count;
    stats.attempts += Number(group._sum?.attempts ?? 0);
    stats.runTimeMs += Number(group._sum?.runTimeMs ?? 0);
    stages.set(group.stage, stats);
  }
  const jobs = [...stages.values()].sort(
    (left, right) => ASSESSMENT_STAGES.indexOf(left.stage) - ASSESSMENT_STAGES.indexOf(right.stage)
  );
  return { findings, requirements: { total: requirementTotal, ...requirements }, jobs };
}
