// campaign-summary.json and campaign-summary.md: what ran, for how long, what it cost where
// the API reports it, and everything that was not analysed.

const PHASE_NAMES = ['preflight', 'scans', 'monitor', 'tools', 'assessment', 'export'];

const EXIT_LABELS = {
  0: 'complete',
  1: 'error',
  2: 'usage error',
  3: 'complete with incomplete units',
  4: 'paused on a provider or account limit',
  5: 'stopped on a provider policy block',
  6: 'stopped by the operator',
};

// What the runner cannot see or control. Written into every summary so that nobody reads more
// into the result than it supports.
export const RUNNER_LIMITATIONS = Object.freeze([
  'Scans cannot be pinned to one provider account: the engine may use any active account of the provider. The summary records the account id the campaign named, not the account each job used.',
  'Egress isolation of the scan runner (proxy allowlists, network mode) is not reported by the API; only the settings the API reports were checked.',
  'Throttle waits are measured by polling and are approximate; per-stage assessment durations are first/last observation times plus the engine-reported job run time.',
  'Token usage comes from the job audit trail (attempt_finished events); jobs whose harness reports no usage are not counted, and API versions without audit events report none.',
  'The snapshot folder is compared with its manifest by file count only; content changes that keep the count are not detected by the runner.',
  'A static assessment of one revision does not test the running system, its deployment or operational processes.',
]);

function msBetween(start, end) {
  const left = Date.parse(start);
  const right = Date.parse(end);
  return Number.isFinite(left) && Number.isFinite(right) ? Math.max(0, right - left) : null;
}

function minutes(ms) {
  return ms === null || ms === undefined ? '-' : `${(ms / 60000).toFixed(1)} min`;
}

export function buildSummary(state, { campaign, campaignFile, campaignFileSha256, exitCode, generatedAt }) {
  const units = Object.values(state.units || {});
  const exportsInfo = state.exports || null;
  const usageByScan = exportsInfo?.usage?.scans || {};
  const scans = units.map((unit) => ({
    unit: unit.key,
    workflow: unit.workflow,
    workflowId: unit.workflowId,
    scope: unit.scope,
    scanId: unit.scanId,
    status: unit.status,
    outcome: unit.outcome,
    completeness: unit.completeness,
    createdAt: unit.createdAt,
    finishedAt: unit.finishedAt,
    durationMs: msBetween(unit.createdAt, unit.finishedAt),
    jobsStarted: unit.jobsStarted,
    jobLimit: unit.jobLimit,
    attempts: unit.attempts,
    incompleteUnits: unit.incompleteUnits?.length ?? 0,
    refusedUnits: unit.refusedUnits ?? 0,
    resumes: unit.resumes,
    throttle: {
      episodes: unit.throttle?.episodes ?? 0,
      totalWaitMs: unit.throttle?.totalWaitMs ?? 0,
      waitingNow: Boolean(unit.throttle?.currentSince),
      kinds: unit.throttle?.kinds ?? [],
    },
    findings: unit.findings,
    tokenUsage: unit.scanId ? (usageByScan[unit.scanId] ?? null) : null,
    error: unit.error,
  }));

  const assessment = state.assessment
    ? {
        id: state.assessment.id,
        name: state.assessment.name,
        status: state.assessment.status,
        stage: state.assessment.stage,
        memberScanIds: state.assessment.memberScanIds,
        startedAt: state.assessment.startedAt,
        finishedAt: state.assessment.finishedAt ?? null,
        durationMs: msBetween(state.assessment.startedAt, state.assessment.finishedAt),
        stagesObserved: Object.fromEntries(
          Object.entries(state.assessment.stages || {}).map(([stage, seen]) => [
            stage,
            { ...seen, observedMs: msBetween(seen.firstSeenAt, seen.lastSeenAt) },
          ])
        ),
        jobsByStage: state.assessment.counts?.jobs ?? null,
        findings: state.assessment.counts?.findings ?? null,
        requirements: state.assessment.counts?.requirements ?? null,
        resumes: state.assessment.resumes,
        rateLimitDeferrals: exportsInfo?.rateLimitDeferrals ?? null,
        tokenUsage: exportsInfo?.usage?.assessment ?? null,
        error: state.assessment.error ?? null,
      }
    : null;

  const excluded = units
    .filter((unit) => !['completed', 'completed_incomplete'].includes(unit.outcome))
    .map((unit) => ({
      unit: unit.key,
      workflow: unit.workflow,
      scanId: unit.scanId,
      outcome: unit.outcome ?? 'not finished',
      error: unit.error,
    }));
  const incompleteUnits = units.flatMap((unit) =>
    (unit.incompleteUnits || []).map((item) => ({ scanId: unit.scanId, workflow: unit.workflow, ...item }))
  );
  const unknownCompleteness = units.filter((unit) => unit.completeness === 'unknown').map((unit) => unit.scanId);

  const phases = Object.fromEntries(
    PHASE_NAMES.map((name, index) => {
      const phase = state.phases?.[name] || null;
      return [
        name,
        phase
          ? { phase: index, ...phase, durationMs: msBetween(phase.startedAt, phase.finishedAt) }
          : { phase: index, status: 'pending' },
      ];
    })
  );

  return {
    summaryVersion: 1,
    generatedAt,
    campaign: {
      id: state.campaignId,
      name: state.name,
      identity: state.identity,
      file: campaignFile,
      fileSha256: campaignFileSha256,
      apiBaseUrl: campaign.api.baseUrl,
    },
    outcome: { exitCode, label: EXIT_LABELS[exitCode] ?? `exit ${exitCode}`, pause: state.pause ?? null },
    revision: state.revision,
    resolved: state.resolved,
    estimate: state.estimate
      ? { exitCode: state.estimate.exitCode, durationMs: state.estimate.durationMs, output: state.estimate.output }
      : null,
    timeline: { phases, runs: state.runs },
    scans,
    totals: {
      scansPlanned: units.length,
      scansCompleted: units.filter((unit) => unit.outcome === 'completed').length,
      scansCompletedIncomplete: units.filter((unit) => unit.outcome === 'completed_incomplete').length,
      scansExcluded: excluded.length,
      jobsStarted: units.reduce((total, unit) => total + (unit.jobsStarted || 0), 0),
      attempts: units.reduce((total, unit) => total + (unit.attempts?.total || 0), 0),
      throttleEpisodes: units.reduce((total, unit) => total + (unit.throttle?.episodes || 0), 0),
      throttleWaitMs: units.reduce((total, unit) => total + (unit.throttle?.totalWaitMs || 0), 0),
      resumes: units.reduce((total, unit) => total + (unit.resumes || 0), 0) + (state.assessment?.resumes || 0),
    },
    assessment,
    toolImport: state.toolImport,
    notAnalysed: {
      excludedScans: excluded,
      incompleteUnits,
      refusedUnits: incompleteUnits.filter((item) => item.status === 'refused').length,
      scansWithUnknownCompleteness: unknownCompleteness,
      toolsNotRun: state.toolImport?.notRun ?? [],
      toolUploadsFailed: state.toolImport?.failed ?? [],
      assessmentFailedJobs: exportsInfo?.failedJobs ?? [],
      reportAnalysisCompleteness: exportsInfo?.report?.analysisCompleteness ?? 'not reported by this API version',
      reportLimitations: exportsInfo?.report?.limitations ?? null,
    },
    exports: exportsInfo
      ? { dir: exportsInfo.dir, files: exportsInfo.files, exportedAt: exportsInfo.exportedAt }
      : null,
    limitations: RUNNER_LIMITATIONS,
  };
}

function table(header, rows) {
  const escape = (value) =>
    String(value ?? '-')
      .replace(/\|/g, '\\|')
      .replace(/\n/g, ' ');
  return [
    `| ${header.join(' | ')} |`,
    `| ${header.map(() => '---').join(' | ')} |`,
    ...rows.map((row) => `| ${row.map(escape).join(' | ')} |`),
  ].join('\n');
}

export function renderSummaryMarkdown(summary) {
  const lines = [];
  const revision = summary.revision || {};
  lines.push(`# Assessment campaign: ${summary.campaign.name}`, '');
  lines.push(`- Campaign id: \`${summary.campaign.id}\``);
  lines.push(`- Outcome: **${summary.outcome.label}** (exit ${summary.outcome.exitCode})`);
  if (summary.outcome.pause) lines.push(`- Paused: ${summary.outcome.pause.message}`);
  lines.push(`- Generated: ${summary.generatedAt}`);
  lines.push(`- Snapshot: \`${revision.snapshot}\`, commit \`${revision.commit}\`, tree \`${revision.tree ?? '-'}\``);
  lines.push(`- Archive SHA-256: \`${revision.archiveSha256}\`; manifest SHA-256: \`${revision.manifestSha256}\``);
  if (summary.resolved?.accountId)
    lines.push(`- Account id (as named by the campaign): \`${summary.resolved.accountId}\``);
  lines.push('');

  lines.push('## Timeline', '');
  lines.push(
    table(
      ['Phase', 'Status', 'Started', 'Finished', 'Duration', 'Runs'],
      Object.entries(summary.timeline.phases).map(([name, phase]) => [
        `${phase.phase} ${name}`,
        phase.status,
        phase.startedAt,
        phase.finishedAt,
        minutes(phase.durationMs),
        phase.runs ?? 0,
      ])
    ),
    ''
  );

  lines.push('## Scans', '');
  lines.push(
    table(
      [
        'Workflow',
        'Scope',
        'Scan',
        'Outcome',
        'Duration',
        'Jobs',
        'Attempts (failed)',
        'Not analysed',
        'Throttle wait',
        'Resumes',
        'Tokens',
      ],
      summary.scans.map((scan) => [
        scan.workflow,
        scan.scope,
        scan.scanId,
        scan.outcome ?? scan.status,
        minutes(scan.durationMs),
        scan.jobLimit ? `${scan.jobsStarted}/${scan.jobLimit}` : scan.jobsStarted,
        scan.attempts ? `${scan.attempts.total} (${scan.attempts.failed})` : '-',
        `${scan.incompleteUnits} (${scan.refusedUnits} refused)`,
        `${minutes(scan.throttle.totalWaitMs)} in ${scan.throttle.episodes}`,
        scan.resumes,
        scan.tokenUsage
          ? scan.tokenUsage.total_tokens || scan.tokenUsage.input_tokens + scan.tokenUsage.output_tokens
          : 'not reported',
      ])
    ),
    ''
  );

  if (summary.assessment) {
    const assessment = summary.assessment;
    lines.push('## Assessment', '');
    lines.push(
      `- Id ${assessment.id}, status **${assessment.status}**, stage ${assessment.stage}; member scans ${assessment.memberScanIds.join(', ')}`
    );
    lines.push(
      `- Duration ${minutes(assessment.durationMs)}, resumes ${assessment.resumes}, rate-limit deferrals ${assessment.rateLimitDeferrals ?? '-'}`
    );
    if (assessment.tokenUsage)
      lines.push(
        `- Tokens: ${assessment.tokenUsage.total_tokens || assessment.tokenUsage.input_tokens + assessment.tokenUsage.output_tokens}`
      );
    if (Array.isArray(assessment.jobsByStage) && assessment.jobsByStage.length) {
      lines.push(
        '',
        table(
          ['Stage', 'Jobs', 'Model jobs', 'Attempts', 'Run time', 'By status', 'Observed'],
          assessment.jobsByStage.map((stage) => [
            stage.stage,
            stage.jobs,
            stage.modelJobs,
            stage.attempts,
            minutes(stage.runTimeMs),
            Object.entries(stage.byStatus || {})
              .map(([status, count]) => `${status} ${count}`)
              .join(', '),
            minutes(assessment.stagesObserved?.[stage.stage]?.observedMs ?? null),
          ])
        )
      );
    }
    lines.push('');
  }

  if (summary.toolImport) {
    const tools = summary.toolImport;
    lines.push('## Deterministic tools', '');
    lines.push(`- Uploaded: ${(tools.uploaded || []).join(', ') || 'none'}`);
    lines.push(`- Already imported: ${(tools.skippedExisting || []).join(', ') || 'none'}`);
    lines.push(`- Failed: ${(tools.failed || []).join(', ') || 'none'}`);
    lines.push(
      `- Not run: ${(tools.notRun || []).map((item) => `${item.tool} (${item.status})`).join(', ') || 'none'}`,
      ''
    );
  }

  const gaps = summary.notAnalysed;
  lines.push('## Not analysed', '');
  lines.push(
    `- Analysis completeness in the report: ${typeof gaps.reportAnalysisCompleteness === 'string' ? gaps.reportAnalysisCompleteness : `${gaps.reportAnalysisCompleteness.status}${gaps.reportAnalysisCompleteness.statement ? ` - ${gaps.reportAnalysisCompleteness.statement}` : ''}`}`
  );
  if (gaps.excludedScans.length) {
    lines.push('- Scans left out of the assessment:');
    for (const scan of gaps.excludedScans)
      lines.push(
        `  - ${scan.workflow} (scan ${scan.scanId ?? '-'}): ${scan.outcome}${scan.error ? ` - ${scan.error}` : ''}`
      );
  } else lines.push('- Every planned scan finished and is a member of the assessment.');
  if (gaps.scansWithUnknownCompleteness.length) {
    lines.push(
      `- Scans whose completeness the API did not report (treated as incomplete): ${gaps.scansWithUnknownCompleteness.join(', ')}`
    );
  }
  if (gaps.incompleteUnits.length) {
    lines.push(
      '',
      table(
        ['Scan', 'Workflow', 'Unit', 'Scope', 'Status', 'Attempts', 'Reason'],
        gaps.incompleteUnits.map((item) => [
          item.scanId,
          item.workflow,
          item.unit_id,
          item.scope,
          item.status,
          item.attempts,
          item.reason,
        ])
      )
    );
  }
  if (gaps.assessmentFailedJobs.length) {
    lines.push('', `Assessment jobs that failed: ${gaps.assessmentFailedJobs.length}`);
    lines.push(
      table(
        ['Job', 'Stage', 'Kind', 'Attempts', 'Error'],
        gaps.assessmentFailedJobs.map((job) => [job.id, job.stage, job.kind, job.attempts, job.error])
      )
    );
  }
  lines.push('');

  if (summary.exports) {
    lines.push('## Files', '');
    lines.push(
      table(
        ['File', 'SHA-256', 'Bytes'],
        summary.exports.files.map((file) => [`exports/${file.file}`, `\`${file.sha256}\``, file.bytes])
      ),
      ''
    );
  }

  lines.push('## Limitations of this run', '');
  for (const limitation of summary.limitations) lines.push(`- ${limitation}`);
  lines.push('');
  return `${lines.join('\n')}\n`;
}
