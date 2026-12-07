// Campaign file loading and validation. A campaign file is one JSON document; the schema is
// documented in docs-site/assessments/campaign-runner.mdx. Relative paths are resolved
// against the directory of the campaign file. Node standard library only.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

export const CAMPAIGN_VERSION = 1;
export const DEFAULT_API_URL = 'http://127.0.0.1:3002';
export const DEFAULT_SCOPE = 'full repository';
export const MAX_MEMBER_SCANS = 50;

// The neutral internal-assessment preset (see docs-site/scans/internal-assessment.mdx). These
// values are fixed: a campaign file cannot change them.
export const NEUTRAL_PRESET = Object.freeze({
  agentSkillIds: Object.freeze([]),
  repeatRuns: 1,
  jobLimitAction: 'complete',
  severityRankerMode: 'neutral',
});
export const DEFAULT_PRESET_NAMES = Object.freeze({
  severityRanker: 'Neutral application security severity',
  postScript: 'Triage note',
});

const ON_POLICY_BLOCK = ['continue', 'stop'];
const LAUNCH_POLICIES = ['immediate', 'queue'];
const STAGE_TOGGLES = ['dedupe', 'validation', 'ranking', 'requirements'];
const SNAPSHOT_FOLDER_RE = /^[A-Za-z0-9._-]+@[0-9a-f]{12}$|^[A-Za-z0-9._-]+$/;
const TOP_LEVEL_KEYS = new Set([
  '$comment',
  'campaignVersion',
  'name',
  'api',
  'outputDir',
  'snapshot',
  'workflows',
  'scopes',
  'model',
  'preset',
  'scans',
  'context',
  'assessment',
  'tools',
  'estimate',
  'requiredSettings',
  'limits',
  'polling',
]);

export class CampaignConfigError extends Error {
  constructor(problems) {
    super(`Invalid campaign file:\n${problems.map((problem) => `  - ${problem}`).join('\n')}`);
    this.name = 'CampaignConfigError';
    this.problems = problems;
  }
}

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function text(value) {
  return typeof value === 'string' ? value.trim() : '';
}

/** Deterministic JSON: object keys sorted, so equal values hash equally. */
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (isObject(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value === undefined ? null : value);
}

export function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex');
}

function positiveNumber(value, fallback, field, problems, { integer = false, min = 0 } = {}) {
  if (value === undefined || value === null) return fallback;
  const ok =
    typeof value === 'number' && Number.isFinite(value) && value >= min && (!integer || Number.isInteger(value));
  if (!ok) {
    problems.push(`${field} must be ${integer ? 'an integer' : 'a number'} of at least ${min}.`);
    return fallback;
  }
  return value;
}

function optionalText(value, field, problems, { max = 20_000 } = {}) {
  if (value === undefined || value === null) return '';
  if (typeof value !== 'string') {
    problems.push(`${field} must be a string.`);
    return '';
  }
  if (value.length > max) problems.push(`${field} must be at most ${max} characters.`);
  return value.trim();
}

function nameList(value, field, problems) {
  if (!Array.isArray(value) || value.length === 0) {
    problems.push(`${field} must be a non-empty array of names.`);
    return [];
  }
  const names = value.map((item) => text(item));
  if (names.some((name) => !name)) problems.push(`${field} entries must be non-empty strings.`);
  if (new Set(names).size !== names.length) problems.push(`${field} must not list a name twice.`);
  return names;
}

function resolvePath(base, value) {
  return path.resolve(base, value);
}

/**
 * Validate a parsed campaign document. Returns the normalized campaign; throws
 * CampaignConfigError listing every problem found.
 */
export function normalizeCampaign(raw, { baseDir = process.cwd() } = {}) {
  const problems = [];
  if (!isObject(raw)) throw new CampaignConfigError(['The campaign file must contain a JSON object.']);
  for (const key of Object.keys(raw)) {
    if (!TOP_LEVEL_KEYS.has(key)) problems.push(`Unknown top-level key "${key}".`);
  }
  if (raw.campaignVersion !== CAMPAIGN_VERSION) problems.push(`campaignVersion must be ${CAMPAIGN_VERSION}.`);
  const name = text(raw.name);
  if (!name) problems.push('name is required.');
  if (name.length > 120) problems.push('name must be at most 120 characters.');

  const api = isObject(raw.api) ? raw.api : {};
  let baseUrl = text(api.baseUrl) || DEFAULT_API_URL;
  try {
    const url = new URL(baseUrl);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
      problems.push('api.baseUrl must be an http(s) URL without credentials, query or fragment.');
    }
    baseUrl = `${url.origin}${url.pathname.replace(/\/+$/, '')}`;
  } catch {
    problems.push('api.baseUrl must be an http(s) URL such as http://127.0.0.1:3002.');
  }
  const tokenEnv = api.tokenEnv === undefined || api.tokenEnv === null ? '' : text(api.tokenEnv);
  if (tokenEnv && !/^[A-Z_][A-Z0-9_]*$/.test(tokenEnv))
    problems.push('api.tokenEnv must be an environment variable name.');
  if ('token' in api)
    problems.push('api.token is not allowed: put the token in an environment variable named by api.tokenEnv.');

  const outputDirText = text(raw.outputDir);
  if (!outputDirText) problems.push('outputDir is required.');

  const snapshot = isObject(raw.snapshot) ? raw.snapshot : {};
  const folder = text(snapshot.folder);
  if (!folder || !SNAPSHOT_FOLDER_RE.test(folder) || folder.includes('..')) {
    problems.push('snapshot.folder must be the name of one folder directly under LOCAL_REPOS_PATH.');
  }
  const manifestText = text(snapshot.manifest);
  if (!manifestText) problems.push('snapshot.manifest must be the path of the <folder>.snapshot.json manifest.');

  const workflows = nameList(raw.workflows, 'workflows', problems);
  const scopesInput = raw.scopes === undefined ? [DEFAULT_SCOPE] : raw.scopes;
  const scopes = nameList(scopesInput, 'scopes', problems);
  if (workflows.length * Math.max(scopes.length, 1) > MAX_MEMBER_SCANS) {
    problems.push(
      `workflows x scopes is ${workflows.length * scopes.length} scans; one assessment takes at most ${MAX_MEMBER_SCANS}.`
    );
  }

  const model = isObject(raw.model) ? raw.model : {};
  const provider = text(model.provider);
  const modelId = text(model.model);
  const harness = text(model.harness);
  if (!provider) problems.push('model.provider is required (for example codex, claude or openrouter).');
  if (!modelId) problems.push('model.model is required.');
  if (!harness) problems.push('model.harness is required (for example codex or claude-code).');

  const preset = isObject(raw.preset) ? raw.preset : {};
  for (const key of Object.keys(preset)) {
    if (!['severityRanker', 'postScript'].includes(key)) {
      problems.push(
        `preset.${key} cannot be set: the neutral preset fixes agent skills, repeat runs and the job-limit action.`
      );
    }
  }

  const scans = isObject(raw.scans) ? raw.scans : {};
  const launchPolicy = scans.launchPolicy === undefined ? 'immediate' : scans.launchPolicy;
  if (!LAUNCH_POLICIES.includes(launchPolicy))
    problems.push(`scans.launchPolicy must be one of ${LAUNCH_POLICIES.join(', ')}.`);
  if (scans.extra !== undefined && !isObject(scans.extra)) problems.push('scans.extra must be an object.');
  const scaWorkflows = scans.scaWorkflows === undefined ? ['security-coverage-dependencies'] : scans.scaWorkflows;
  if (!Array.isArray(scaWorkflows)) problems.push('scans.scaWorkflows must be an array of workflow names.');

  const context = isObject(raw.context) ? raw.context : {};
  if (context.deployment !== undefined && !isObject(context.deployment)) {
    problems.push('context.deployment must be an object of deployment facts.');
  }

  const assessment = isObject(raw.assessment) ? raw.assessment : {};
  const asvsLevel = assessment.asvsLevel === undefined ? 2 : assessment.asvsLevel;
  if (![1, 2, 3].includes(asvsLevel)) problems.push('assessment.asvsLevel must be 1, 2 or 3.');
  if (assessment.stages !== undefined) {
    if (!isObject(assessment.stages)) problems.push('assessment.stages must be an object.');
    else {
      for (const [key, value] of Object.entries(assessment.stages)) {
        if (!STAGE_TOGGLES.includes(key) || typeof value !== 'boolean') {
          problems.push(`assessment.stages.${key} is not a boolean stage toggle (${STAGE_TOGGLES.join(', ')}).`);
        }
      }
    }
  }
  if (assessment.model !== undefined && assessment.model !== null && !isObject(assessment.model)) {
    problems.push('assessment.model must be an object (provider, harness, model, thinkingEffort, accessProgram).');
  }

  const tools = raw.tools === undefined || raw.tools === null ? null : raw.tools;
  if (tools !== null && (!isObject(tools) || !text(tools.outputDir))) {
    problems.push('tools.outputDir must name the run-deterministic-tools.sh output directory.');
  }

  const estimate = raw.estimate === undefined || raw.estimate === null ? null : raw.estimate;
  if (estimate !== null) {
    if (!isObject(estimate) || !Array.isArray(estimate.command) || !estimate.command.length) {
      problems.push('estimate.command must be a non-empty array: the program and its arguments (no shell).');
    } else if (estimate.command.some((part) => typeof part !== 'string' || !part)) {
      problems.push('estimate.command entries must be non-empty strings.');
    }
  }

  const requiredSettings = raw.requiredSettings === undefined ? {} : raw.requiredSettings;
  if (!isObject(requiredSettings)) problems.push('requiredSettings must be an object of setting name to value.');

  const limits = isObject(raw.limits) ? raw.limits : {};
  const onPolicyBlock = limits.onPolicyBlock === undefined ? 'continue' : limits.onPolicyBlock;
  if (!ON_POLICY_BLOCK.includes(onPolicyBlock))
    problems.push(`limits.onPolicyBlock must be one of ${ON_POLICY_BLOCK.join(', ')}.`);
  if (limits.resumeTransientFailures !== undefined && typeof limits.resumeTransientFailures !== 'boolean') {
    problems.push('limits.resumeTransientFailures must be true or false.');
  }
  const polling = isObject(raw.polling) ? raw.polling : {};

  const normalized = {
    name,
    campaignFileDir: baseDir,
    api: {
      baseUrl,
      tokenEnv: tokenEnv || null,
      requestTimeoutMs:
        positiveNumber(api.requestTimeoutSeconds, 60, 'api.requestTimeoutSeconds', problems, { min: 1 }) * 1000,
    },
    outputDir: outputDirText ? resolvePath(baseDir, outputDirText) : '',
    snapshot: {
      folder,
      manifest: manifestText ? resolvePath(baseDir, manifestText) : '',
      localPath: text(snapshot.localPath) ? resolvePath(baseDir, text(snapshot.localPath)) : null,
    },
    workflows,
    scopes,
    model: {
      provider,
      harness,
      model: modelId,
      thinkingEffort: text(model.thinkingEffort) || null,
      postProcessingThinkingEffort: text(model.postProcessingThinkingEffort) || null,
      accessProgram: text(model.accessProgram) || null,
      account: text(model.account) || null,
      requireSoleActiveAccount: model.requireSoleActiveAccount === true,
    },
    preset: {
      severityRanker: text(preset.severityRanker) || DEFAULT_PRESET_NAMES.severityRanker,
      postScript: text(preset.postScript) || DEFAULT_PRESET_NAMES.postScript,
    },
    scans: {
      jobLimit: positiveNumber(scans.jobLimit, null, 'scans.jobLimit', problems, { integer: true, min: 1 }),
      maxConcurrent: positiveNumber(scans.maxConcurrent, 1, 'scans.maxConcurrent', problems, { integer: true, min: 1 }),
      launchPolicy,
      extra: isObject(scans.extra) ? scans.extra : {},
      scaConfigFile: text(scans.scaConfigFile) ? resolvePath(baseDir, text(scans.scaConfigFile)) : null,
      scaWorkflows: Array.isArray(scaWorkflows) ? scaWorkflows.map(text).filter(Boolean) : [],
    },
    context: {
      deployment: isObject(context.deployment) ? context.deployment : null,
      deploymentText: optionalText(context.deploymentText, 'context.deploymentText', problems),
      attackerModel: optionalText(context.attackerModel, 'context.attackerModel', problems, { max: 4000 }),
    },
    assessment: {
      name: optionalText(assessment.name, 'assessment.name', problems, { max: 150 }) || name,
      asvsLevel,
      jobLimit: positiveNumber(assessment.jobLimit, null, 'assessment.jobLimit', problems, { integer: true, min: 1 }),
      severityRanker: text(assessment.severityRanker) || null,
      stages: isObject(assessment.stages) ? assessment.stages : null,
      model: isObject(assessment.model) ? assessment.model : null,
    },
    tools:
      tools && isObject(tools)
        ? {
            outputDir: resolvePath(baseDir, text(tools.outputDir)),
            manifest: text(tools.manifest) ? resolvePath(baseDir, text(tools.manifest)) : null,
            required: tools.required === true,
          }
        : null,
    estimate:
      estimate && isObject(estimate)
        ? {
            command: Array.isArray(estimate.command) ? estimate.command.map(String) : [],
            timeoutMs:
              positiveNumber(estimate.timeoutSeconds, 600, 'estimate.timeoutSeconds', problems, { min: 1 }) * 1000,
          }
        : null,
    requiredSettings: isObject(requiredSettings) ? requiredSettings : {},
    limits: {
      maxRateLimitWaitMs:
        positiveNumber(limits.maxRateLimitWaitSeconds, 6 * 3600, 'limits.maxRateLimitWaitSeconds', problems) * 1000,
      maxStallMs:
        limits.maxStallSeconds === undefined || limits.maxStallSeconds === null
          ? null
          : positiveNumber(limits.maxStallSeconds, null, 'limits.maxStallSeconds', problems) * 1000,
      resumeTransientFailures: limits.resumeTransientFailures === true,
      maxResumesPerScan: positiveNumber(limits.maxResumesPerScan, 1, 'limits.maxResumesPerScan', problems, {
        integer: true,
      }),
      maxAssessmentResumes: positiveNumber(limits.maxAssessmentResumes, 1, 'limits.maxAssessmentResumes', problems, {
        integer: true,
      }),
      onPolicyBlock,
    },
    polling: {
      initialMs: positiveNumber(polling.initialSeconds, 15, 'polling.initialSeconds', problems) * 1000,
      maxMs: positiveNumber(polling.maxSeconds, 300, 'polling.maxSeconds', problems) * 1000,
      factor: positiveNumber(polling.factor, 1.5, 'polling.factor', problems, { min: 1 }),
    },
  };
  if (normalized.polling.maxMs < normalized.polling.initialMs) normalized.polling.maxMs = normalized.polling.initialMs;
  if (problems.length) throw new CampaignConfigError(problems);
  return normalized;
}

export function loadCampaign(file) {
  const absolute = path.resolve(file);
  let text;
  try {
    text = readFileSync(absolute, 'utf8');
  } catch (error) {
    throw new CampaignConfigError([`Cannot read ${absolute} (${error.code || 'error'}).`]);
  }
  let raw;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new CampaignConfigError([`${absolute} is not valid JSON.`]);
  }
  const campaign = normalizeCampaign(raw, { baseDir: path.dirname(absolute) });
  return { campaign, file: absolute, fileSha256: sha256Hex(text) };
}

/**
 * The parts of a campaign that define which scans exist. A state file created for one
 * identity refuses to continue under another, so editing them never silently mixes two
 * campaigns. Limits, polling and output paths can change between runs.
 */
export function campaignIdentity(campaign, manifestSha256) {
  return sha256Hex(
    canonicalJson({
      snapshot: campaign.snapshot.folder,
      manifestSha256,
      workflows: campaign.workflows,
      scopes: campaign.scopes,
      model: {
        provider: campaign.model.provider,
        harness: campaign.model.harness,
        model: campaign.model.model,
        thinkingEffort: campaign.model.thinkingEffort,
        accessProgram: campaign.model.accessProgram,
      },
      preset: campaign.preset,
      jobLimit: campaign.scans.jobLimit,
    })
  );
}

/** One planned scan per workflow and scope, in campaign order. */
export function plannedUnits(campaign) {
  const units = [];
  for (const workflow of campaign.workflows) {
    campaign.scopes.forEach((scope, index) => {
      units.push({ key: `${workflow}#${index + 1}`, workflow, scope, scopeIndex: index + 1 });
    });
  }
  return units;
}
