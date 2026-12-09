// Runs one backend action against the database in DATABASE_URL and prints the result as JSON.
// Used by the engine end-to-end tests so they exercise the real backend code paths
// (continue scan, refresh assessment, account toggle) instead of re-implementing them in SQL.
//
//   node e2e_backend_actions.mjs continue-scan <scanId> <jobLimit>
//   node e2e_backend_actions.mjs continue-scan-to-completion <scanId> <maxJobs>
//   node e2e_backend_actions.mjs continuation <scanId>
//   node e2e_backend_actions.mjs resume-scan <scanId>
//   node e2e_backend_actions.mjs refresh-assessment <assessmentId> [jobLimit]
//   node e2e_backend_actions.mjs refresh-availability <assessmentId>
//   node e2e_backend_actions.mjs resume-assessment <assessmentId>
//   node e2e_backend_actions.mjs set-account-enabled <provider> <path> <true|false> <runtimeConfigPath>
//   node e2e_backend_actions.mjs scan-status-summary <scanId>
//   node e2e_backend_actions.mjs unit-retry-preview <scanId>
//   node e2e_backend_actions.mjs retry-failed-units <scanId> [jobLimit]

import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const backend = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'backend', 'src');
const [action, ...args] = process.argv.slice(2);

function replacer(_key, value) {
  return typeof value === 'bigint' ? Number(value) : value;
}

async function main() {
  if (action === 'set-account-enabled') {
    const { setAccountEnabled } = await import(join(backend, 'lib', 'accountEnablement.js'));
    const [provider, path, enabled, runtimeConfigPath] = args;
    return setAccountEnabled(provider, path, enabled === 'true', { runtimeConfigPath });
  }
  const { prisma } = await import(join(backend, 'db.js'));
  try {
    if (action === 'continue-scan') {
      const { continueScan } = await import(join(backend, 'routes', 'scans.js'));
      const body = args[1] === 'null' ? { jobLimit: null } : { jobLimit: Number(args[1]) };
      const result = await prisma.$transaction((tx) => continueScan(tx, BigInt(args[0]), body));
      return { kind: result.kind, error: result.error ?? null, continuation: result.continuation ?? null };
    }
    if (action === 'continue-scan-to-completion') {
      const { continueScan } = await import(join(backend, 'routes', 'scans.js'));
      const body = { runToCompletion: true, maxJobs: Number(args[1]) };
      const result = await prisma.$transaction((tx) => continueScan(tx, BigInt(args[0]), body));
      return { kind: result.kind, error: result.error ?? null, continuation: result.continuation ?? null };
    }
    if (action === 'resume-scan') {
      // PATCH /api/scans/:id {status: "pending"} (no model change, so no catalog check runs).
      const { patchScanIfPresent } = await import(join(backend, 'routes', 'scans.js'));
      const result = await prisma.$transaction((tx) =>
        patchScanIfPresent(tx, BigInt(args[0]), { status: 'pending' }, { assertAvailable: async () => {} })
      );
      return { kind: result.kind };
    }
    if (action === 'scan-status-summary') {
      // The statusSummary of GET /api/scans and GET /api/scans/:id.
      const { assembleScans } = await import(join(backend, 'lib', 'repo.js'));
      const scans = await prisma.scan.findMany({ where: { id: BigInt(args[0]) } });
      const [scan] = await assembleScans(scans);
      return scan.statusSummary;
    }
    if (action === 'unit-retry-preview') {
      const { scanUnitRetryPreview } = await import(join(backend, 'routes', 'scans.js'));
      const scan = await prisma.scan.findUnique({ where: { id: BigInt(args[0]) } });
      return scanUnitRetryPreview(prisma, scan);
    }
    if (action === 'retry-failed-units') {
      const { retryFailedUnits } = await import(join(backend, 'routes', 'scans.js'));
      const body = args[1] ? { jobLimit: Number(args[1]) } : {};
      const result = await prisma.$transaction((tx) => retryFailedUnits(tx, BigInt(args[0]), body));
      return { kind: result.kind, error: result.error ?? null, retry: result.retry ?? null };
    }
    if (action === 'continuation') {
      const { scanContinuationPreview } = await import(join(backend, 'routes', 'scans.js'));
      const scan = await prisma.scan.findUnique({ where: { id: BigInt(args[0]) } });
      return scanContinuationPreview(prisma, scan);
    }
    const { assertModelSelectionAvailable } = await import(join(backend, 'lib', 'modelSelection.js'));
    // The codex provider "configured" check reads login files of this host; the catalog check is real.
    const assertAvailable = (selection, options) =>
      assertModelSelectionAvailable(selection, { ...options, providerConfigured: async () => true });
    if (action === 'refresh-assessment') {
      const { refreshAssessment } = await import(join(backend, 'routes', 'assessments.js'));
      const body = args[1] ? { jobLimit: Number(args[1]) } : {};
      const result = await prisma.$transaction(
        (tx) => refreshAssessment(tx, BigInt(args[0]), body, { assertAvailable }),
        { timeout: 30_000 }
      );
      return { kind: result.kind, error: result.error ?? null, round: result.round ?? null };
    }
    if (action === 'resume-assessment') {
      const { changeAssessmentStatus } = await import(join(backend, 'routes', 'assessments.js'));
      const result = await prisma.$transaction((tx) => changeAssessmentStatus(tx, BigInt(args[0]), 'pending'));
      return { kind: result.kind, error: result.error ?? null };
    }
    if (action === 'acknowledge-integrity') {
      const { acknowledgeRefreshIntegrity } = await import(join(backend, 'routes', 'assessments.js'));
      const result = await prisma.$transaction((tx) =>
        acknowledgeRefreshIntegrity(tx, BigInt(args[0]), { reason: args[1], acknowledgedBy: args[2] })
      );
      return { kind: result.kind, error: result.error ?? null, round: result.round ?? null };
    }
    if (action === 'refresh-availability') {
      const { assessmentRefreshAvailability } = await import(join(backend, 'routes', 'assessments.js'));
      const row = await prisma.securityAssessment.findUnique({ where: { id: BigInt(args[0]) } });
      return assessmentRefreshAvailability(prisma, row);
    }
    throw new Error(`unknown action ${action}`);
  } finally {
    await prisma.$disconnect();
  }
}

main().then(
  (result) => {
    process.stdout.write(`\nE2E_RESULT ${JSON.stringify({ ok: true, result }, replacer)}\n`);
  },
  (error) => {
    const failure = { ok: false, name: error?.name, message: error?.message, errors: error?.errors ?? null };
    process.stdout.write(`\nE2E_RESULT ${JSON.stringify(failure, replacer)}\n`);
  }
);
