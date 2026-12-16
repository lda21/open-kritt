// Presentation helpers for the Operations view (engine concurrency status from
// GET /api/operations). Pure functions only, so they can be unit-tested.

export const OPERATIONS_POLL_MS = 5000;

const num = (value) => (typeof value === 'number' && Number.isFinite(value) ? value : null);
const int = (value) => num(value) ?? 0;

// Bottlenecks where work is waiting on the provider side: throttling, or no
// account with the needed access program and usage left ("out of usage").
const WAITING_BOTTLENECK_CODES = new Set(['provider_throttling', 'no_eligible_account']);

export function bottleneckTone(code) {
  return WAITING_BOTTLENECK_CODES.has(code) ? 'pend' : 'run';
}

export function formatDuration(seconds) {
  const value = num(seconds);
  if (value === null) return '—';
  if (value < 1) return '0 s';
  if (value < 60) return `${Math.round(value)} s`;
  const minutes = value / 60;
  if (minutes < 60) return `${Math.round(minutes)} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) {
    const rest = Math.round(minutes - hours * 60);
    return rest ? `${hours} h ${String(rest).padStart(2, '0')} min` : `${hours} h`;
  }
  const days = Math.floor(hours / 24);
  const restHours = Math.round(hours - days * 24);
  return restHours ? `${days} d ${restHours} h` : `${days} d`;
}

export function formatBytes(bytes) {
  const value = num(bytes);
  if (value === null) return '—';
  const gib = value / 1024 ** 3;
  if (gib >= 1) return `${gib >= 100 ? Math.round(gib) : gib.toFixed(1)} GiB`;
  return `${Math.round(value / 1024 ** 2)} MiB`;
}

export function formatPercent(fraction, digits = 0) {
  const value = num(fraction);
  return value === null ? '—' : `${(value * 100).toFixed(digits)}%`;
}

export function formatRate(perMinute) {
  const value = num(perMinute);
  if (value === null) return '—';
  return value >= 10 ? value.toFixed(0) : value.toFixed(value >= 1 ? 1 : 2);
}

// An estimate as shown to people: always labelled as an estimate, with its basis,
// and "unknown" (never a number) when the remaining work is not known.
export function describeEstimate(estimate) {
  if (!estimate) {
    return { known: false, text: 'Unknown', range: null, note: 'No estimate reported', basis: null, lowerBound: null };
  }
  const eta = num(estimate.eta_seconds);
  const low = num(estimate.eta_low_seconds);
  const high = num(estimate.eta_high_seconds);
  const lowerBound = num(estimate.known_work_eta_seconds);
  const basis = estimate.basis || null;
  const scope = estimate.scope || null;
  if (estimate.remaining_known && eta !== null) {
    if (eta === 0) {
      return { known: true, text: 'Done', range: null, note: 'No jobs left in scope', basis, scope, lowerBound };
    }
    const range = low !== null && high !== null && Math.round(high) !== Math.round(low) ? [low, high] : null;
    return {
      known: true,
      text: `~${formatDuration(eta)}`,
      range: range ? `${formatDuration(range[0])} – ${formatDuration(range[1])}` : null,
      note: null,
      basis,
      scope,
      lowerBound,
    };
  }
  const rawReason = estimate.unknown_reason || 'Remaining work not known yet';
  const reason = rawReason.charAt(0).toUpperCase() + rawReason.slice(1);
  return {
    known: false,
    text: 'Unknown',
    range: null,
    note:
      lowerBound !== null && lowerBound > 0
        ? `Known jobs alone: at least ${formatDuration(lowerBound)}. ${reason}`
        : reason,
    basis,
    scope,
    lowerBound,
  };
}

// Disk throughput in MB/s (1 MB = 1024 × 1024 bytes, the unit cloud providers use for
// provisioned throughput) and operations per second.
export function formatMbPerSecond(value) {
  const v = num(value);
  if (v === null) return '—';
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} MB/s`;
}

export function formatOpsPerSecond(value) {
  const v = num(value);
  if (v === null) return '—';
  return `${v >= 10 ? Math.round(v) : v.toFixed(1)} ops/s`;
}

// Read and write activity of the disk that holds the engine data directory, with the
// share of the provisioned IOPS / throughput when those are configured.
export function diskActivityModel(activity, limits = {}) {
  const disk = activity && typeof activity === 'object' ? activity : {};
  const readOps = num(disk.read_ops_per_second);
  const writeOps = num(disk.write_ops_per_second);
  const readMb = num(disk.read_mb_per_second);
  const writeMb = num(disk.write_mb_per_second);
  const ops = readOps === null && writeOps === null ? null : int(readOps) + int(writeOps);
  const mb = readMb === null && writeMb === null ? null : int(readMb) + int(writeMb);
  const provisionedIops = num(limits.disk_provisioned_iops) > 0 ? limits.disk_provisioned_iops : null;
  const provisionedMb = num(limits.disk_provisioned_throughput_mb) > 0 ? limits.disk_provisioned_throughput_mb : null;
  const shares = [
    provisionedIops && ops !== null ? ops / provisionedIops : null,
    provisionedMb && mb !== null ? mb / provisionedMb : null,
  ].filter((value) => value !== null);
  return {
    available: Boolean(disk.available),
    measured: ops !== null || mb !== null,
    reason: typeof disk.reason === 'string' ? disk.reason : null,
    device: typeof disk.device === 'string' ? disk.device : null,
    readOps,
    writeOps,
    readMb,
    writeMb,
    ops,
    mb,
    provisionedIops,
    provisionedMb,
    // The busier of the two against what the disk is provisioned for; null without a figure.
    usedFraction: shares.length ? Math.max(...shares) : null,
  };
}

// How many reports in the history each bottleneck held work back, most frequent first.
export function bottleneckTally(history) {
  const counts = new Map();
  for (const point of history || []) {
    const code = point?.bottleneck;
    if (typeof code !== 'string' || !code) continue;
    counts.set(code, (counts.get(code) || 0) + 1);
  }
  return [...counts.entries()]
    .map(([code, count]) => ({ code, count }))
    .sort((a, b) => b.count - a.count || a.code.localeCompare(b.code));
}

// ok / warn / crit for a value where higher is worse. Never shown as colour alone.
export function levelFor(value, warnAt, critAt) {
  const v = num(value);
  if (v === null) return 'unknown';
  if (num(critAt) !== null && v >= critAt) return 'crit';
  if (num(warnAt) !== null && v >= warnAt) return 'warn';
  return 'ok';
}

export const LEVEL_LABEL = { ok: 'OK', warn: 'High', crit: 'Critical', unknown: 'Not reported' };

export function viewState(response, { error = null } = {}) {
  if (!response) return error ? 'error' : 'loading';
  if (!response.available) return 'not_reported';
  if (response.stale) return 'stale';
  return 'live';
}

function sumValues(object) {
  return Object.values(object || {}).reduce((total, value) => total + int(value), 0);
}

const SCAN_PHASE_LABEL = {
  workflow: 'Workflow',
  post_processing: 'Post-processing',
  prewarming: 'Preparing cache',
  prewarming_cache: 'Preparing cache',
  running: 'Workflow',
  rate_limited: 'Rate limited',
};

// Everything the page shows, derived once from the API response.
export function operationsModel(response) {
  const status = response?.status || {};
  const pools = status.pools || {};
  const runners = pools.runners || {};
  const assessment = pools.assessment || {};
  const queue = status.queue || {};
  const progress = status.progress || {};
  const estimates = status.estimates || {};
  const units = status.engine_running_units || {};
  const names = response?.names || { scans: {}, assessments: {} };
  const scanWork = status.scan_work || {};
  const scanJobs = progress.scan_jobs || {};
  const activeScans = progress.active_scans || {};
  const assessmentJobs = queue.assessment_jobs || {};
  const assessmentProgress = progress.assessment_progress || {};

  const runningUnits = int(runners.running);
  const scanUnits = units.scans || {};
  const assessmentUnits = units.assessments || {};
  const totalUnits = sumValues(scanUnits) + sumValues(assessmentUnits) || runningUnits;

  const scanIds = [
    ...new Set([
      ...Object.keys(estimates.scans || {}),
      ...Object.keys(activeScans),
      ...Object.keys(scanUnits),
      ...Object.keys(scanWork),
    ]),
  ].sort((a, b) => Number(a) - Number(b));
  const scans = scanIds.map((id) => {
    const work = scanWork[id] || {};
    const jobs = scanJobs[id] || {};
    const estimate = (estimates.scans || {})[id] || null;
    const phase = estimate?.phase || work.phase || activeScans[id] || null;
    const pending = num(work.pending_jobs);
    const running = int(phase === 'workflow' ? (jobs.running_step ?? jobs.running) : jobs.running);
    const share = int(scanUnits[id]);
    return {
      id,
      kind: 'scan',
      href: `/scans/${id}`,
      name: names.scans?.[id]?.name || `Scan #${id}`,
      detail: names.scans?.[id]?.workflowName || null,
      phase: SCAN_PHASE_LABEL[phase] || phase || '—',
      runners: share,
      share: totalUnits ? share / totalUnits : 0,
      running,
      queued: pending,
      done: int(jobs.done),
      failed: int(jobs.failed),
      incomplete: pending === null ? null : pending + running,
      estimate: describeEstimate(estimate),
    };
  });

  const assessmentIds = [
    ...new Set([
      ...Object.keys(estimates.assessments || {}),
      ...Object.keys(assessmentJobs),
      ...Object.keys(assessmentUnits),
    ]),
  ].sort((a, b) => Number(a) - Number(b));
  const assessments = assessmentIds.map((id) => {
    const jobs = assessmentJobs[id] || {};
    const progressEntry = assessmentProgress[id] || {};
    const estimate = (estimates.assessments || {})[id] || null;
    const share = int(assessmentUnits[id]);
    const pending = num(jobs.pending);
    return {
      id,
      kind: 'assessment',
      href: `/assessments/${id}`,
      name: names.assessments?.[id]?.name || `Assessment #${id}`,
      detail: null,
      phase: jobs.stage || estimate?.stage || names.assessments?.[id]?.stage || '—',
      runners: share,
      share: totalUnits ? share / totalUnits : 0,
      running: int(jobs.running),
      queued: pending ?? 0,
      done: int(progressEntry.stage_done),
      failed: int(progressEntry.failed),
      incomplete: int(pending) + int(jobs.running),
      estimate: describeEstimate(estimate),
    };
  });

  const byStatus = queue.scans_by_status || {};
  const pendingScanJobs = scans.reduce((total, row) => total + int(row.queued), 0);
  const pendingAssessmentJobs = assessments.reduce((total, row) => total + int(row.queued), 0);
  const unknownQueued = scans.some((row) => row.queued === null);
  const durations = progress.job_durations || {};
  const host = status.host || {};
  const limits = status.limits || {};
  const adaptive = limits.adaptive || {};
  const throttleKinds = { ...(runners.throttle_events_by_kind || {}) };
  for (const [kind, count] of Object.entries(assessment.throttle_events_by_kind || {})) {
    throttleKinds[kind] = Math.max(throttleKinds[kind] || 0, int(count));
  }
  const backoff = [runners, assessment].find((pool) => pool.backoff_active) || null;
  const history = Array.isArray(status.history) ? status.history : [];

  return {
    mode: status.mode || runners.mode || 'fixed',
    timestamp: status.timestamp || null,
    intervalSeconds: num(status.interval_seconds),
    runners: {
      running: runningUnits,
      waiting: int(runners.waiting),
      target: num(runners.target),
      minimum: num(runners.minimum),
      maximum: num(runners.maximum),
      state: runners.state || null,
      reasons: runners.reasons || [],
      jobsPerMinute: num(runners.jobs_per_minute),
      latencyRecent: num(runners.latency_recent_seconds),
      latencyBaseline: num(runners.latency_baseline_seconds),
    },
    assessmentPool: {
      running: int(assessment.running),
      target: num(assessment.target),
      maximum: num(assessment.maximum),
    },
    queued: {
      scanJobs: pendingScanJobs,
      assessmentJobs: pendingAssessmentJobs,
      waitingScans: int(byStatus.pending) + int(byStatus.queued),
      rateLimitedScans: int(byStatus.rate_limited),
      waitingUnits: int(runners.waiting),
      accountWaiting: int(status.provider_accounts?.waiting),
      unknownQueued,
    },
    bottleneck: status.bottleneck || null,
    durations: {
      avg: num(durations.avg_seconds),
      p95: num(durations.p95_seconds),
      completed: int(durations.completed),
      windowMinutes: num(durations.window_minutes) ?? num(estimates.window_minutes) ?? 10,
    },
    overall: describeEstimate(estimates.overall),
    overallRaw: estimates.overall || null,
    windowMinutes: num(estimates.window_minutes) ?? 10,
    host: {
      cpu: num(host.cpu_utilization),
      cpuCount: num(host.cpu_count),
      load: num(host.load1_per_cpu),
      memoryUsed: num(host.memory_available_fraction) === null ? null : 1 - host.memory_available_fraction,
      memoryTotal: num(host.memory_total_bytes),
      memoryAvailable: num(host.memory_available_bytes),
      diskFree: num(host.disk_free_bytes),
      diskFloorGb: num(limits.min_free_storage_gb),
      ioPressure: num(host.io_pressure),
      ioPressureAvg60: num(host.io_pressure_avg60),
      ioPressureAvg300: num(host.io_pressure_avg300),
      disk: diskActivityModel(host.disk_activity, limits),
      memoryPressure: num(host.memory_pressure),
      cpuPressure: num(host.cpu_pressure),
      engineMemory: num(host.engine_memory_used_fraction),
      engineCpuPressure: num(host.engine_cpu_pressure),
      engineMemoryPressure: num(host.engine_memory_pressure),
    },
    thresholds: {
      cpuLow: num(adaptive.cpu_low_percent) ?? 75,
      cpuHigh: num(adaptive.cpu_high_percent) ?? 90,
      memoryLow: num(adaptive.memory_low_percent) ?? 10,
      pressureHigh: num(adaptive.pressure_high_percent) ?? 20,
      dbHigh: num(adaptive.db_connections_high_percent) ?? 80,
    },
    throttling: {
      events: int(runners.throttle_events) || int(assessment.throttle_events),
      kinds: throttleKinds,
      backoffActive: Boolean(backoff),
      backoffRemaining: backoff ? num(backoff.backoff_remaining_seconds) : null,
    },
    accounts: status.provider_accounts || null,
    database: status.database_connections || null,
    scans,
    assessments,
    history,
    bottleneckTally: bottleneckTally(history),
  };
}

// Seconds of backoff left now, counting down from the engine's report.
export function backoffRemainingNow(remainingAtReport, ageSeconds, sinceFetchSeconds = 0) {
  const remaining = num(remainingAtReport);
  if (remaining === null) return null;
  return Math.max(0, remaining - int(ageSeconds) - Math.max(0, int(sinceFetchSeconds)));
}

// Scale history values to SVG points; nulls break the line.
export function sparklinePoints(values, { width, height, min = null, max = null, pad = 2 }) {
  const numbers = values.map(num);
  const present = numbers.filter((value) => value !== null);
  if (present.length < 2) return [];
  const lo = min ?? Math.min(...present);
  const hi = max ?? Math.max(...present);
  const span = hi - lo || 1;
  const step = (width - pad * 2) / (numbers.length - 1);
  return numbers.map((value, index) =>
    value === null
      ? null
      : [
          Number((pad + index * step).toFixed(1)),
          Number((height - pad - ((value - lo) / span) * (height - pad * 2)).toFixed(1)),
        ]
  );
}

export function sparklinePath(points) {
  let path = '';
  let pen = false;
  for (const point of points) {
    if (!point) {
      pen = false;
      continue;
    }
    path += `${pen ? 'L' : 'M'}${point[0]} ${point[1]}`;
    pen = true;
  }
  return path;
}

// A compact one-line summary for a scan or assessment (OperationsSummary chip).
export function itemSummary(response, { scanId = null, assessmentId = null } = {}) {
  if (!response?.available) return null;
  const model = operationsModel(response);
  const row = scanId
    ? model.scans.find((item) => item.id === String(scanId))
    : assessmentId
      ? model.assessments.find((item) => item.id === String(assessmentId))
      : null;
  return { model, row, stale: Boolean(response.stale) };
}
