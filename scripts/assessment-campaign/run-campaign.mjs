#!/usr/bin/env node
/**
 * Assessment campaign runner: drive the scans of a prepared local snapshot and one security
 * assessment over them through the open-kritt HTTP API, unattended and resumable.
 *
 *   node scripts/assessment-campaign/run-campaign.mjs <campaign.json> [options]
 *
 * Options:
 *   --dry-run      resolve everything and print the plan; create nothing, write nothing
 *   --phase <n>    run only phase n (0 preflight, 1 scans, 2 monitor, 3 tools, 4 assessment, 5 export)
 *   --until <n>    run phases 0..n
 *   --estimate     run the campaign's estimate.command during preflight and record its output
 *   --status       print the campaign's progress (read-only)
 *   --stop         ask the API to pause/stop the campaign's scans and assessment; resumable
 *   --json         print events as JSON lines (and --status as JSON)
 *
 * Exit codes: 0 complete, 3 complete with incomplete units, 4 paused on a provider or account
 * limit, 5 stopped on a provider policy block, 6 stopped by the operator, 1 error, 2 usage.
 *
 * The campaign file format is documented in docs-site/assessments/campaign-runner.mdx and
 * campaign.example.json. The API token, if one is needed, is read from the environment
 * variable named by api.tokenEnv and is never printed. Node.js 20+, standard library only.
 */
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { campaignStatus, EXIT, runCampaign, stopCampaign } from './lib/campaign.mjs';
import { CampaignConfigError, loadCampaign } from './lib/config.mjs';

const USAGE = `Usage: node scripts/assessment-campaign/run-campaign.mjs <campaign.json>
  [--dry-run | --status | --stop] [--phase <n> | --until <n>] [--estimate] [--json]`;

export class UsageError extends Error {}

export function parseArgs(argv) {
  const options = {
    file: null,
    dryRun: false,
    status: false,
    stop: false,
    estimate: false,
    json: false,
    phase: null,
    until: null,
  };
  const phaseNumber = (flag, value) => {
    if (!/^[0-5]$/.test(String(value ?? ''))) throw new UsageError(`${flag} needs a phase number from 0 to 5.`);
    return Number(value);
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') return { help: true };
    if (arg === '--dry-run') options.dryRun = true;
    else if (arg === '--status') options.status = true;
    else if (arg === '--stop') options.stop = true;
    else if (arg === '--estimate') options.estimate = true;
    else if (arg === '--json') options.json = true;
    else if (arg === '--phase' || arg === '--until') {
      options[arg.slice(2)] = phaseNumber(arg, argv[index + 1]);
      index += 1;
    } else if (arg === '--campaign') {
      options.file = argv[index + 1] ?? null;
      index += 1;
    } else if (arg.startsWith('--')) throw new UsageError(`Unknown option ${arg}.`);
    else if (options.file === null) options.file = arg;
    else throw new UsageError('Give one campaign file.');
  }
  if (!options.file) throw new UsageError('Give the campaign file.');
  if ([options.dryRun, options.status, options.stop].filter(Boolean).length > 1) {
    throw new UsageError('Use only one of --dry-run, --status and --stop.');
  }
  if (options.phase !== null && options.until !== null) throw new UsageError('Use --phase or --until, not both.');
  return options;
}

export async function main(
  argv = process.argv.slice(2),
  { env = process.env, fetchImpl = fetch, stdout, stderr } = {}
) {
  const out = stdout || ((line) => process.stdout.write(`${line}\n`));
  const err = stderr || ((line) => process.stderr.write(`${line}\n`));
  let options;
  let loaded;
  try {
    options = parseArgs(argv);
    if (options.help) {
      out(USAGE);
      return EXIT.complete;
    }
    loaded = loadCampaign(options.file);
  } catch (error) {
    if (error instanceof UsageError) {
      err(`run-campaign: ${error.message}\n${USAGE}`);
      return EXIT.usage;
    }
    if (error instanceof CampaignConfigError) {
      err(`run-campaign: ${error.message}`);
      return EXIT.usage;
    }
    throw error;
  }
  const { campaign } = loaded;
  const token = campaign.api.tokenEnv ? env[campaign.api.tokenEnv] || null : null;
  if (campaign.api.tokenEnv && !token) {
    err(`run-campaign: the environment variable ${campaign.api.tokenEnv} (api.tokenEnv) is not set.`);
    return EXIT.usage;
  }
  const common = {
    campaign,
    campaignFile: loaded.file,
    campaignFileSha256: loaded.fileSha256,
    token,
    fetchImpl,
    stdout: out,
    jsonStdout: options.json,
  };
  if (options.status) return campaignStatus(common);
  if (options.stop) return stopCampaign(common);
  return runCampaign({
    ...common,
    dryRun: options.dryRun,
    phase: options.phase,
    until: options.until,
    estimate: options.estimate,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  process.exitCode = await main();
}
