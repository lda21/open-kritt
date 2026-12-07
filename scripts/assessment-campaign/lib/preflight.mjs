// Phase 0: read-only checks and name resolution. Nothing here changes the API, the settings or
// the snapshot; problems are collected and reported together.
import { execFile } from 'node:child_process';
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { manifestEntries } from '../../security-tools/import-tool-results.mjs';
import { ApiError } from './api.mjs';
import { sha256Hex } from './config.mjs';

// Settings that decide what an agent can reach or how often a refused request is resent.
// The runner prints them and compares them with requiredSettings; it never changes them.
export const ISOLATION_SETTING_KEYS = Object.freeze([
  'disableScanWebTools',
  'cyberSafetyRetryCount',
  'retryCount',
  'codexFastMode',
  'harnessTimeoutSeconds',
  'maxConcurrentScans',
  'workerCount',
  'maxWorkersPerScan',
  'assessmentWorkers',
]);

const COMMIT_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

export class PreflightError extends Error {
  constructor(problems) {
    super(`Preflight failed:\n${problems.map((problem) => `  - ${problem}`).join('\n')}`);
    this.name = 'PreflightError';
    this.problems = problems;
  }
}

function asArray(value, key) {
  if (Array.isArray(value)) return value;
  if (Array.isArray(value?.[key])) return value[key];
  if (Array.isArray(value?.items)) return value.items;
  return [];
}

function settingValues(response) {
  const settings = response && typeof response.settings === 'object' && response.settings ? response.settings : {};
  return Object.fromEntries(
    Object.entries(settings).map(([key, entry]) => [
      key,
      entry && typeof entry === 'object' && 'value' in entry ? entry.value : entry,
    ])
  );
}

/** Count non-directory entries the way scripts/snapshot-local-repo.mjs does. */
export function countSnapshotEntries(root) {
  let count = 0;
  const stack = [root];
  while (stack.length) {
    const current = stack.pop();
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      if (entry.isDirectory()) stack.push(path.join(current, entry.name));
      else count += 1;
    }
  }
  return count;
}

export function isInside(child, parent) {
  const relative = path.relative(parent, child);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

function readManifest(file, problems, label) {
  let bytes;
  try {
    bytes = readFileSync(file);
  } catch (error) {
    problems.push(`Cannot read the ${label} ${file} (${error.code || 'error'}).`);
    return null;
  }
  try {
    return { data: JSON.parse(bytes.toString('utf8')), sha256: sha256Hex(bytes) };
  } catch {
    problems.push(`The ${label} ${file} is not valid JSON.`);
    return null;
  }
}

function checkModel(selection, catalog, problems, warnings, label) {
  const providers = asArray(catalog, 'providers');
  const entry = providers.find((provider) => provider?.provider === selection.provider);
  if (!entry) {
    problems.push(`${label}: provider "${selection.provider}" is not configured in this installation.`);
    return;
  }
  const models = Array.isArray(entry.models) ? entry.models : [];
  const model = models.find((item) => item?.id === selection.model);
  if (entry.input === 'select' && entry.status === 'ready' && !model) {
    problems.push(`${label}: model "${selection.model}" is not in the ${selection.provider} model catalog.`);
  } else if (!model) {
    warnings.push(
      `${label}: the ${selection.provider} catalog does not list "${selection.model}" (catalog ${entry.status || 'unknown'}); the API validates it when the scan is created.`
    );
  }
  const efforts = Array.isArray(model?.thinkingEfforts) ? model.thinkingEfforts : [];
  if (selection.thinkingEffort && efforts.length && !efforts.includes(selection.thinkingEffort)) {
    problems.push(
      `${label}: thinking effort "${selection.thinkingEffort}" is not offered for this model (${efforts.join(', ')}).`
    );
  }
  if (selection.accessProgram) {
    if (selection.provider !== 'codex') {
      problems.push(`${label}: an access program can only be used with the codex provider.`);
    } else if (!Array.isArray(model?.accessPrograms) || !model.accessPrograms.includes(selection.accessProgram)) {
      problems.push(`${label}: the catalog does not list access program "${selection.accessProgram}" for this model.`);
    }
  }
}

function runEstimator(command, { timeoutMs, cwd }) {
  return new Promise((resolve) => {
    const started = Date.now();
    execFile(
      command[0],
      command.slice(1),
      { cwd, timeout: timeoutMs, maxBuffer: 1024 * 1024, windowsHide: true, shell: false },
      (error, stdout, stderr) => {
        resolve({
          exitCode: error ? (typeof error.code === 'number' ? error.code : null) : 0,
          signal: error?.signal ?? null,
          spawnError: error && typeof error.code === 'string' ? error.code : null,
          durationMs: Date.now() - started,
          stdout: String(stdout || ''),
          stderr: String(stderr || '').slice(0, 4000),
        });
      }
    );
  });
}

/**
 * Resolve names to ids and check that the API, its settings and the snapshot match the
 * campaign. Returns { resolved, revision, tools, sca, warnings, estimate }; throws
 * PreflightError listing every problem.
 */
export async function preflight({ campaign, api, log, redactor, runEstimate = false, previous = null }) {
  const problems = [];
  const warnings = [];

  try {
    const health = await api.get('/api/health');
    if (health?.status !== 'ok') problems.push('GET /api/health did not report status "ok".');
  } catch (error) {
    throw new PreflightError([`The API at ${api.baseUrl} is not reachable: ${error.message}`]);
  }

  // Settings: reported, compared, never changed.
  const values = settingValues(await api.get('/api/settings'));
  const isolation = Object.fromEntries(
    ISOLATION_SETTING_KEYS.filter((key) => key in values).map((key) => [key, values[key]])
  );
  log.info(
    'settings',
    `API settings: ${
      Object.entries(isolation)
        .map(([key, value]) => `${key}=${JSON.stringify(value)}`)
        .join(', ') || '(none reported)'
    }`,
    { settings: isolation }
  );
  for (const [key, expected] of Object.entries(campaign.requiredSettings)) {
    if (!(key in values)) problems.push(`Setting ${key} is required by the campaign but the API does not report it.`);
    else if (JSON.stringify(values[key]) !== JSON.stringify(expected)) {
      problems.push(
        `Setting ${key} is ${JSON.stringify(values[key])} but the campaign requires ${JSON.stringify(expected)}. Change it in Settings (the runner never changes settings).`
      );
    }
  }

  // Workflows by name.
  const workflows = asArray(await api.get('/api/workflows'), 'workflows');
  const workflowIds = {};
  const workflowRecords = {};
  for (const name of campaign.workflows) {
    const matches = workflows.filter((workflow) => workflow?.name === name);
    if (matches.length === 0) problems.push(`Workflow "${name}" is not installed in this API.`);
    else if (matches.length > 1) problems.push(`Workflow name "${name}" is ambiguous (${matches.length} workflows).`);
    else {
      workflowIds[name] = String(matches[0].id);
      workflowRecords[name] = matches[0];
      const needed = (Array.isArray(matches[0].extra) ? matches[0].extra : []).filter(
        (key) => campaign.scans.extra[key] === undefined || campaign.scans.extra[key] === ''
      );
      if (needed.length)
        problems.push(`Workflow "${name}" needs scan extra values: ${needed.join(', ')} (scans.extra).`);
    }
  }
  for (const name of campaign.scans.scaWorkflows) {
    if (campaign.scans.scaConfigFile && !campaign.workflows.includes(name)) {
      warnings.push(`scans.scaWorkflows names "${name}", which this campaign does not run.`);
    }
  }

  // Severity rankers and post-script by name.
  const rankers = asArray(await api.get('/api/severity-rankers'), 'severityRankers');
  const findRanker = (name, label) => {
    const matches = rankers.filter((ranker) => ranker?.name === name);
    if (matches.length !== 1) {
      problems.push(`${label} "${name}" ${matches.length ? 'is ambiguous' : 'is not installed'}.`);
      return null;
    }
    return matches[0];
  };
  const scanRanker = findRanker(campaign.preset.severityRanker, 'Severity ranker');
  if (scanRanker && scanRanker.mode !== 'neutral') {
    problems.push(`Severity ranker "${scanRanker.name}" is not a neutral-mode ranker; the neutral preset needs one.`);
  }
  const assessmentRanker = campaign.assessment.severityRanker
    ? findRanker(campaign.assessment.severityRanker, 'Assessment severity ranker')
    : scanRanker;
  const postScripts = asArray(await api.get('/api/post-scripts'), 'postScripts');
  const postScriptMatches = postScripts.filter((script) => script?.name === campaign.preset.postScript);
  if (postScriptMatches.length !== 1) {
    problems.push(
      `Post-script "${campaign.preset.postScript}" ${postScriptMatches.length ? 'is ambiguous' : 'is not installed'}.`
    );
  }

  // Models and access programs.
  const catalog = await api.get('/api/model-catalog');
  checkModel(campaign.model, catalog, problems, warnings, 'Scans');
  const assessmentModel = {
    provider: campaign.assessment.model?.provider || campaign.model.provider,
    harness: campaign.assessment.model?.harness || campaign.model.harness,
    model: campaign.assessment.model?.model || campaign.model.model,
    thinkingEffort: campaign.assessment.model?.thinkingEffort || campaign.model.thinkingEffort,
    accessProgram:
      campaign.assessment.model && 'accessProgram' in campaign.assessment.model
        ? campaign.assessment.model.accessProgram || null
        : campaign.model.accessProgram,
  };
  if (campaign.assessment.model) checkModel(assessmentModel, catalog, problems, warnings, 'Assessment');

  // Accounts: labels and e-mail addresses are only ever used to redact output.
  let accountId = null;
  let accountsResponse = null;
  try {
    accountsResponse = await api.get('/api/accounts');
  } catch (error) {
    if (campaign.model.account) problems.push(`The accounts API is not available (${error.message}).`);
    else warnings.push('The accounts API is not available; account status was not checked.');
  }
  if (campaign.model.account) redactor.add(campaign.model.account);
  const providers = asArray(accountsResponse, 'providers');
  for (const provider of providers) {
    for (const account of Array.isArray(provider?.accounts) ? provider.accounts : []) {
      if (account?.label && account.label !== 'Account') redactor.add(account.label);
      if (account?.email) redactor.add(account.email);
    }
  }
  if (accountsResponse) {
    const provider = providers.find((item) => item?.id === campaign.model.provider);
    const accounts = Array.isArray(provider?.accounts) ? provider.accounts : [];
    const active = accounts.filter((account) => account?.active);
    if (campaign.model.account) {
      const wanted = campaign.model.account;
      const matches = accounts.filter((account) => [account?.id, account?.label, account?.email].includes(wanted));
      if (matches.length !== 1) {
        problems.push(
          `The configured ${campaign.model.provider} account ${matches.length ? 'matches several accounts' : 'was not found'} (the name is not printed).`
        );
      } else {
        const [account] = matches;
        accountId = account.id || null;
        if (!account.active)
          problems.push(`The selected ${campaign.model.provider} account (id ${accountId}) is not active.`);
        // Account status kinds: backend accounts.js ACCOUNT_STATUS_KINDS.
        if (['expired', 'missing'].includes(account.statusKind)) {
          problems.push(
            `The selected ${campaign.model.provider} account (id ${accountId}) reports status ${account.statusKind}.`
          );
        } else if (['limited', 'stale', 'warning'].includes(account.statusKind)) {
          warnings.push(
            `The selected ${campaign.model.provider} account (id ${accountId}) reports status ${account.statusKind}.`
          );
        }
        const others = active.filter((item) => item !== account);
        if (others.length && campaign.model.requireSoleActiveAccount) {
          problems.push(
            `${others.length} other active ${campaign.model.provider} account(s) (ids ${others.map((item) => item.id).join(', ')}) could also serve jobs; deactivate them or set requireSoleActiveAccount to false.`
          );
        } else if (others.length) {
          warnings.push(
            `The engine may also use ${others.length} other active ${campaign.model.provider} account(s) (ids ${others.map((item) => item.id).join(', ')}): scans cannot be pinned to one account.`
          );
        }
      }
    } else if (provider && !active.length && ['codex', 'claude'].includes(campaign.model.provider)) {
      warnings.push(`No active ${campaign.model.provider} account is reported.`);
    }
  }

  // Snapshot and its manifest.
  let revision = null;
  const manifest = readManifest(campaign.snapshot.manifest, problems, 'snapshot manifest');
  if (manifest) {
    const data = manifest.data || {};
    if (data.snapshot !== campaign.snapshot.folder) {
      problems.push(`The snapshot manifest is for "${data.snapshot}", not "${campaign.snapshot.folder}".`);
    }
    if (!COMMIT_RE.test(String(data.commit || ''))) problems.push('The snapshot manifest has no full commit SHA.');
    if (!/^[0-9a-f]{64}$/.test(String(data.archive_sha256 || '')))
      problems.push('The snapshot manifest has no archive_sha256.');
    if (data.source_revision?.commit !== data.commit)
      problems.push('The snapshot manifest source_revision does not match its commit.');
    revision = {
      snapshot: campaign.snapshot.folder,
      commit: data.commit ?? null,
      tree: data.tree ?? null,
      origin: data.origin ?? null,
      archiveSha256: data.archive_sha256 ?? null,
      fileCount: Number.isInteger(data.file_count) ? data.file_count : null,
      snapshotCreatedAt: data.created_at ?? null,
      manifestFile: campaign.snapshot.manifest,
      manifestSha256: manifest.sha256,
      warnings: Array.isArray(data.warnings) ? data.warnings.map(String) : [],
    };
    for (const warning of revision.warnings) warnings.push(`Snapshot: ${warning}`);
  }
  const localRepos = asArray(await api.get('/api/local-repos'), 'repos');
  if (!localRepos.some((repo) => repo?.name === campaign.snapshot.folder)) {
    problems.push(`The API does not list the local folder "${campaign.snapshot.folder}" under LOCAL_REPOS_PATH.`);
  } else if (revision) {
    try {
      const stats = await api.get(`/api/local-repos/${encodeURIComponent(campaign.snapshot.folder)}/stats`);
      if (Array.isArray(stats?.snapshotIssues) && stats.snapshotIssues.length) {
        problems.push(
          `The API reports ${stats.snapshotIssues.length} entries in the snapshot folder that cannot be copied safely.`
        );
      }
      if (stats?.complete && revision.fileCount !== null && stats.fileCount !== revision.fileCount) {
        problems.push(
          `The snapshot folder has ${stats.fileCount} files but its manifest records ${revision.fileCount}: the folder was changed after it was exported.`
        );
      }
    } catch (error) {
      if (error instanceof ApiError && error.status === 404)
        problems.push('The API cannot count the snapshot folder (404).');
      else warnings.push(`The snapshot folder could not be counted through the API (${error.message}).`);
    }
  }
  if (campaign.snapshot.localPath && revision) {
    try {
      if (!lstatSync(campaign.snapshot.localPath).isDirectory())
        problems.push('snapshot.localPath is not a directory.');
      else if (path.basename(campaign.snapshot.localPath) !== campaign.snapshot.folder) {
        problems.push('snapshot.localPath does not end in the snapshot folder name.');
      } else {
        const count = countSnapshotEntries(campaign.snapshot.localPath);
        if (revision.fileCount !== null && count !== revision.fileCount) {
          problems.push(`snapshot.localPath has ${count} files but the manifest records ${revision.fileCount}.`);
        }
      }
    } catch (error) {
      problems.push(`Cannot read snapshot.localPath (${error.code || 'error'}).`);
    }
    if (campaign.outputDir && isInside(campaign.outputDir, campaign.snapshot.localPath)) {
      problems.push('outputDir is inside the snapshot folder; the runner never writes into the snapshot.');
    }
  }

  // Deterministic tool output (optional).
  let tools = null;
  if (campaign.tools) {
    const manifestFile = campaign.tools.manifest || path.join(campaign.tools.outputDir, 'manifest.json');
    const toolManifest = readManifest(manifestFile, problems, 'tool manifest');
    if (toolManifest) {
      try {
        const entries = manifestEntries(toolManifest.data, path.dirname(manifestFile));
        const notRun = (toolManifest.data.tools || [])
          .filter((entry) => entry && entry.status !== 'ok')
          .map((entry) => ({ tool: String(entry.tool || ''), status: String(entry.status || 'unknown') }));
        tools = {
          dir: path.dirname(manifestFile),
          manifestFile,
          manifestSha256: toolManifest.sha256,
          targetName: typeof toolManifest.data.target_name === 'string' ? toolManifest.data.target_name : null,
          entries: entries.map((entry) => ({
            name: entry.name,
            tool: entry.toolName,
            format: entry.format,
            sha256: entry.sha256,
          })),
          notRun,
        };
        if (!entries.length) warnings.push('The tool manifest lists no successful tool output.');
      } catch (error) {
        problems.push(`The tool manifest is not usable: ${error.message}`);
      }
    }
  }

  // Advisory data for dependency workflows (optional).
  let sca = null;
  if (campaign.scans.scaConfigFile) {
    const scaFile = readManifest(campaign.scans.scaConfigFile, problems, 'SCA configuration file');
    if (scaFile) {
      const data = scaFile.data;
      if (!data || typeof data !== 'object' || Array.isArray(data) || !(data.deterministic_tools || data.sca)) {
        problems.push(
          'scans.scaConfigFile must hold the output of sca-to-scan-config.mjs ({"deterministic_tools": ...}).'
        );
      } else sca = { file: campaign.scans.scaConfigFile, sha256: scaFile.sha256, configuration: data };
    }
  }

  // Other work on the instance competes with the campaign; report it.
  try {
    const running = await api.get('/api/scans', { status: 'running', page: 1, pageSize: 1 });
    const count = Number(running?.totalItems ?? running?.runningCount ?? 0);
    if (count > 0) warnings.push(`${count} scan(s) are already active on this instance.`);
  } catch {
    // Informational only.
  }

  // Optional workload estimate.
  let estimate = null;
  if (runEstimate) {
    if (!campaign.estimate) problems.push('--estimate needs estimate.command in the campaign file.');
    else {
      const substitutions = {
        '{snapshotFolder}': campaign.snapshot.folder,
        '{snapshotManifest}': campaign.snapshot.manifest,
        '{snapshotPath}': campaign.snapshot.localPath || '',
      };
      const command = campaign.estimate.command.map((part) =>
        Object.entries(substitutions).reduce(
          (value, [token, replacement]) => value.split(token).join(replacement),
          part
        )
      );
      const result = await runEstimator(command, {
        timeoutMs: campaign.estimate.timeoutMs,
        cwd: campaign.campaignFileDir,
      });
      let parsed;
      try {
        parsed = JSON.parse(result.stdout);
      } catch {
        parsed = null;
      }
      estimate = {
        command,
        ...result,
        stdout: parsed === null ? result.stdout.slice(0, 64 * 1024) : null,
        output: parsed,
        stdoutSha256: sha256Hex(result.stdout),
      };
      if (result.exitCode !== 0)
        warnings.push(`The estimator exited with ${result.exitCode ?? result.signal ?? result.spawnError}.`);
      log.info('estimate', `Estimator finished (exit ${result.exitCode}, ${result.durationMs} ms)`, {
        exitCode: result.exitCode,
        durationMs: result.durationMs,
      });
    }
  }

  const resolved = {
    workflowIds,
    postScriptId: postScriptMatches.length === 1 ? String(postScriptMatches[0].id) : null,
    severityRankerId: scanRanker ? String(scanRanker.id) : null,
    severityRankerSha256: scanRanker ? sha256Hex(String(scanRanker.content ?? '')) : null,
    assessmentSeverityRankerId: assessmentRanker ? String(assessmentRanker.id) : null,
    accountId,
    model: {
      provider: campaign.model.provider,
      harness: campaign.model.harness,
      model: campaign.model.model,
      thinkingEffort: campaign.model.thinkingEffort,
      accessProgram: campaign.model.accessProgram,
    },
    assessmentModel,
    settings: isolation,
  };

  // A resumed campaign must resolve to the same things it started with.
  if (previous) {
    const changed = [];
    for (const [name, id] of Object.entries(previous.workflowIds || {})) {
      if (workflowIds[name] !== undefined && workflowIds[name] !== id)
        changed.push(`workflow "${name}" id ${id} -> ${workflowIds[name]}`);
    }
    for (const key of ['postScriptId', 'severityRankerId', 'severityRankerSha256', 'assessmentSeverityRankerId']) {
      if (previous[key] && resolved[key] && previous[key] !== resolved[key]) changed.push(key);
    }
    if (changed.length) {
      problems.push(
        `The API resolves differently than when this campaign started: ${changed.join(', ')}. Start a new campaign (new outputDir).`
      );
    }
  }

  for (const warning of warnings) log.warn('preflight_warning', warning);
  if (problems.length) throw new PreflightError(problems);
  return {
    resolved,
    revision,
    tools,
    sca,
    warnings,
    estimate,
    scanRankerContent: scanRanker ? String(scanRanker.content ?? '') : '',
    workflowRecords,
  };
}
