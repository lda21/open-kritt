// Sample GET /api/operations responses for tests and UI previews (not used by the app).

const BASE_TIME = Date.parse('2026-12-07T10:00:00Z');

function history(count, fn) {
  return Array.from({ length: count }, (_, index) => ({
    timestamp: new Date(BASE_TIME - (count - 1 - index) * 60_000).toISOString(),
    ...fn(index),
  }));
}

const LIMITS = {
  worker_count: 16,
  memory_capacity_workers: 12,
  max_concurrent_scans: 4,
  max_workers_per_scan: 8,
  workers_per_account: 6,
  assessment_workers: 4,
  min_free_storage_gb: 20,
  adaptive: {
    minimum: 2,
    interval_seconds: 30,
    cpu_high_percent: 90,
    cpu_low_percent: 75,
    memory_low_percent: 10,
    pressure_high_percent: 20,
    throttle_cooldown_seconds: 300,
    db_connections_high_percent: 80,
  },
};

function pool(overrides = {}) {
  return {
    pool: 'runners',
    mode: 'adaptive',
    state: 'steady',
    reasons: [],
    target: 2,
    minimum: 2,
    maximum: 12,
    running: 0,
    waiting: 0,
    completed_total: 0,
    jobs_per_minute: 0,
    latency_recent_seconds: null,
    latency_baseline_seconds: null,
    throttle_events: 0,
    throttle_events_by_kind: {},
    backoff_active: false,
    backoff_remaining_seconds: 0,
    ...overrides,
  };
}

const HOST_IDLE = {
  cpu_count: 16,
  cpu_utilization: 0.06,
  load1_per_cpu: 0.05,
  memory_total_bytes: 64 * 1024 ** 3,
  memory_available_bytes: 52 * 1024 ** 3,
  memory_available_fraction: 52 / 64,
  disk_free_bytes: 310 * 1024 ** 3,
  cpu_pressure: 0.1,
  memory_pressure: 0,
  io_pressure: 0.2,
  engine_cpu_pressure: 0,
  engine_memory_pressure: 0,
  engine_memory_used_fraction: 0.18,
};

function idle() {
  return {
    available: true,
    stale: false,
    ageSeconds: 4,
    staleAfterSeconds: 100,
    names: { scans: {}, assessments: {} },
    status: {
      timestamp: new Date(BASE_TIME).toISOString(),
      interval_seconds: 30,
      mode: 'adaptive',
      host: HOST_IDLE,
      pools: { runners: pool(), assessment: pool({ pool: 'assessment', target: 1, minimum: 1, maximum: 4 }) },
      database_connections: { open: 9, max: 200 },
      engine_running_units: { scans: {}, assessments: {} },
      queue: { scans_by_status: {}, running_step_jobs_by_scan: {}, assessment_jobs: {} },
      progress: {
        active_scans: {},
        scan_jobs: {},
        assessment_progress: {},
        job_durations: { window_minutes: 10, completed: 0, avg_seconds: null, p95_seconds: null },
      },
      provider_accounts: { limit_per_account: 6, active: 0, waiting: 0, accounts_in_use: 0, accounts_at_limit: 0 },
      limits: LIMITS,
      scan_work: {},
      bottleneck: {
        code: 'no_queued_work',
        summary: 'No queued work',
        detail: 'Nothing is running or waiting.',
        limit: null,
      },
      estimates: {
        window_minutes: 10,
        scans: {},
        assessments: {},
        overall: {
          scope: 'all running scans and assessments',
          remaining_jobs: 0,
          remaining_known: true,
          completions_in_window: 0,
          window_minutes: 10,
          jobs_per_minute: 0,
          eta_seconds: 0,
          eta_low_seconds: 0,
          eta_high_seconds: 0,
          known_work_eta_seconds: 0,
          unknown_reason: null,
          basis: '0 jobs remaining ÷ 0.00 jobs/min over the last 10 min',
        },
      },
      history: history(40, (i) => ({
        target: 2,
        maximum: 12,
        running: i > 30 ? 0 : 1,
        waiting: 0,
        jobs_per_minute: i > 30 ? 0 : 0.4,
        assessment_running: 0,
        cpu_percent: 6,
        memory_used_percent: 19,
      })),
    },
  };
}

function busy() {
  const response = idle();
  const status = response.status;
  status.host = {
    ...HOST_IDLE,
    cpu_utilization: 0.71,
    load1_per_cpu: 0.8,
    memory_available_bytes: 21 * 1024 ** 3,
    memory_available_fraction: 21 / 64,
    disk_free_bytes: 140 * 1024 ** 3,
    io_pressure: 6.4,
    io_pressure_avg60: 5.1,
    io_pressure_avg300: 4.2,
    disk_activity: {
      available: true,
      device: 'nvme1n1',
      seconds: 60,
      reason: null,
      read_ops_per_second: 42.5,
      write_ops_per_second: 610,
      read_mb_per_second: 1.25,
      write_mb_per_second: 38.4,
    },
    memory_pressure: 1.2,
    engine_cpu_pressure: 3.1,
    engine_memory_used_fraction: 0.62,
  };
  status.pools.runners = pool({
    state: 'holding',
    reasons: [],
    target: 12,
    running: 12,
    waiting: 7,
    completed_total: 418,
    jobs_per_minute: 4.6,
    latency_recent_seconds: 151,
    latency_baseline_seconds: 139,
  });
  status.pools.assessment = pool({
    pool: 'assessment',
    target: 4,
    minimum: 1,
    maximum: 4,
    running: 3,
    jobs_per_minute: 1.2,
  });
  status.database_connections = { open: 61, max: 200 };
  status.engine_running_units = { scans: { 41: 6, 42: 2, 44: 1 }, assessments: { 7: 3 } };
  status.queue = {
    scans_by_status: { running: 2, post_processing: 1, queued: 2 },
    running_step_jobs_by_scan: { 41: 6, 42: 2 },
    running_post_process_jobs_by_scan: { 44: 1 },
    assessment_jobs: { 7: { stage: 'validation', pending: 38, running: 3 } },
  };
  status.progress = {
    active_scans: { 41: 'running', 42: 'running', 44: 'post_processing' },
    scan_jobs: {
      41: {
        done: 212,
        failed: 3,
        running: 6,
        running_step: 6,
        recent_completed: 24,
        recent_completed_step: 24,
        first_started_seconds_ago: 5400,
      },
      42: {
        done: 64,
        failed: 0,
        running: 2,
        running_step: 2,
        recent_completed: 8,
        recent_completed_step: 8,
        first_started_seconds_ago: 2400,
      },
      44: {
        done: 141,
        failed: 1,
        running: 1,
        running_step: 0,
        recent_completed: 5,
        recent_completed_step: 0,
        first_started_seconds_ago: 7200,
      },
    },
    assessment_progress: { 7: { stage_done: 51, failed: 2, recent_completed: 12, first_started_seconds_ago: 3000 } },
    job_durations: { window_minutes: 10, completed: 49, avg_seconds: 142.3, p95_seconds: 388.9 },
  };
  status.scan_work = {
    41: {
      phase: 'workflow',
      pending_jobs: 54,
      pending_depths: [2],
      running_depths: [2],
      last_depth: 2,
      remaining_known: true,
      unknown_reason: null,
      scope: 'workflow phase',
      recorded_seconds_ago: 3,
    },
    42: {
      phase: 'workflow',
      pending_jobs: 17,
      pending_depths: [0, 1],
      running_depths: [0],
      last_depth: 2,
      remaining_known: false,
      unknown_reason: 'later workflow depths are enumerated from the results of earlier ones',
      recorded_seconds_ago: 5,
    },
    44: {
      phase: 'post_processing',
      pending_jobs: null,
      remaining_known: false,
      unknown_reason: 'post-processing jobs are generated as earlier batches finish',
      recorded_seconds_ago: 12,
    },
  };
  status.provider_accounts = { limit_per_account: 6, active: 12, waiting: 0, accounts_in_use: 2, accounts_at_limit: 0 };
  status.bottleneck = {
    code: 'configured_maximum',
    summary: 'Configured maximum reached',
    detail:
      'All 12 runners are busy. The memory budget lowers ENGINE_WORKER_COUNT 16 to 12 (ENGINE_MEMORY_RESERVE_GB, ENGINE_SCAN_RUNNER_MEMORY_RESERVATION_MB).',
    limit: { name: 'memory budget', value: 12 },
  };
  status.estimates = {
    window_minutes: 10,
    scans: {
      41: {
        scope: 'workflow phase',
        phase: 'workflow',
        remaining_jobs: 60,
        remaining_known: true,
        completions_in_window: 24,
        window_minutes: 10,
        jobs_per_minute: 2.4,
        eta_seconds: 1500,
        eta_low_seconds: 1250.8,
        eta_high_seconds: 1875.3,
        known_work_eta_seconds: 1500,
        unknown_reason: null,
        basis: '60 jobs remaining ÷ 2.40 jobs/min over the last 10 min',
      },
      42: {
        scope: 'workflow phase',
        phase: 'workflow',
        remaining_jobs: 19,
        remaining_known: false,
        completions_in_window: 8,
        window_minutes: 10,
        jobs_per_minute: 0.8,
        eta_seconds: null,
        eta_low_seconds: null,
        eta_high_seconds: null,
        known_work_eta_seconds: 1425,
        unknown_reason: 'later workflow depths are enumerated from the results of earlier ones',
        basis: '19 jobs remaining ÷ 0.80 jobs/min over the last 10 min',
      },
      44: {
        scope: 'scan',
        phase: 'post_processing',
        remaining_jobs: 1,
        remaining_known: false,
        completions_in_window: 5,
        window_minutes: 10,
        jobs_per_minute: 0.5,
        eta_seconds: null,
        eta_low_seconds: null,
        eta_high_seconds: null,
        known_work_eta_seconds: 120,
        unknown_reason: 'post-processing jobs are generated as earlier batches finish',
        basis: '1 jobs remaining ÷ 0.50 jobs/min over the last 10 min',
      },
    },
    assessments: {
      7: {
        scope: 'validation stage',
        stage: 'validation',
        remaining_jobs: 41,
        remaining_known: false,
        completions_in_window: 12,
        window_minutes: 10,
        jobs_per_minute: 1.2,
        eta_seconds: null,
        eta_low_seconds: null,
        eta_high_seconds: null,
        known_work_eta_seconds: 2050,
        unknown_reason: 'later stages are planned when this stage finishes',
        basis: '41 jobs remaining ÷ 1.20 jobs/min over the last 10 min',
      },
    },
    overall: {
      scope: 'all running scans and assessments',
      remaining_jobs: 121,
      remaining_known: false,
      completions_in_window: 49,
      window_minutes: 10,
      jobs_per_minute: 4.9,
      eta_seconds: null,
      eta_low_seconds: null,
      eta_high_seconds: null,
      known_work_eta_seconds: 1481.6,
      unknown_reason: '3 of 4 running scans or assessments have unknown remaining work',
      basis: '121 jobs remaining ÷ 4.90 jobs/min over the last 10 min',
    },
  };
  status.history = history(90, (i) => ({
    target: Math.min(12, 2 + Math.floor(i / 4)),
    maximum: 12,
    running: Math.min(12, 2 + Math.floor(i / 4)),
    waiting: 7,
    jobs_per_minute: Math.min(4.8, 0.5 + i * 0.06 + (i % 5) * 0.08),
    assessment_running: 3,
    cpu_percent: Math.min(72, 10 + i * 0.8),
    memory_used_percent: Math.min(68, 19 + i * 0.6),
    io_pressure: 2 + (i % 7),
    io_pressure_avg60: 4 + (i % 3),
    disk_write_ops_per_second: 400 + i * 2,
    disk_write_mb_per_second: 20 + (i % 10) * 2,
    bottleneck: i < 30 ? 'ramping_up' : 'configured_maximum',
  }));
  response.names = {
    scans: {
      41: { name: 'acme/payments-api', workflowName: 'Deep audit', status: 'running' },
      42: { name: 'acme/web-frontend', workflowName: 'Quick triage', status: 'running' },
      44: { name: 'legacy-monolith', workflowName: 'Deep audit', status: 'post_processing' },
    },
    assessments: { 7: { name: 'Q4 platform review', stage: 'validation', status: 'running' } },
  };
  return response;
}

function throttled() {
  const response = busy();
  const status = response.status;
  status.pools.runners = {
    ...status.pools.runners,
    state: 'throttle_backoff',
    reasons: ['provider:rate_limited'],
    target: 6,
    running: 6,
    waiting: 11,
    jobs_per_minute: 1.1,
    throttle_events: 9,
    throttle_events_by_kind: { rate_limited: 7, provider_throttled: 2 },
    backoff_active: true,
    backoff_remaining_seconds: 184,
  };
  status.provider_accounts = { limit_per_account: 6, active: 6, waiting: 3, accounts_in_use: 1, accounts_at_limit: 1 };
  status.queue.scans_by_status = { running: 1, rate_limited: 1, post_processing: 1, queued: 2 };
  status.bottleneck = {
    code: 'provider_throttling',
    summary: 'Provider throttling (backing off, 184 s left)',
    detail:
      'The provider reported provider_throttled, rate_limited; the runners target is held at 6 until the cooldown ends.',
    limit: { name: 'ENGINE_ADAPTIVE_THROTTLE_COOLDOWN_SECONDS', value: 300 },
  };
  status.history = status.history.map((point, index) =>
    index > 70 ? { ...point, target: 6, running: 6, jobs_per_minute: 1 + (index % 3) * 0.2 } : point
  );
  return response;
}

// A run slowed by disk I/O: the 10 s stall figure dips below the threshold while the
// 1 and 5 min figures stay above it, and the disk is close to its provisioned IOPS.
function diskBound() {
  const response = busy();
  const status = response.status;
  status.host = {
    ...status.host,
    io_pressure: 4,
    io_pressure_avg60: 23.5,
    io_pressure_avg300: 27.9,
    disk_activity: {
      ...status.host.disk_activity,
      read_ops_per_second: 120,
      write_ops_per_second: 2760,
      read_mb_per_second: 4.5,
      write_mb_per_second: 96.2,
    },
  };
  status.limits = { ...status.limits, disk_provisioned_iops: 3000, disk_provisioned_throughput_mb: 125 };
  status.pools.runners = { ...status.pools.runners, state: 'pressure', reasons: ['io stall 28.0%'], target: 5 };
  status.bottleneck = {
    code: 'disk_io',
    summary: 'Disk I/O pressure',
    detail: 'io stall 28.0% (lowering the runners target)',
    limit: { name: 'ENGINE_ADAPTIVE_PRESSURE_HIGH_PERCENT', value: 20 },
  };
  status.history = status.history.map((point, index) => ({
    ...point,
    bottleneck: index % 3 === 0 ? 'ramping_up' : 'disk_io',
  }));
  return response;
}

function stale() {
  const response = busy();
  response.stale = true;
  response.ageSeconds = 1460;
  return response;
}

function offline() {
  return { available: false, reason: 'not_reported' };
}

export const OPERATIONS_FIXTURES = { idle, busy, throttled, diskBound, stale, offline };

export function operationsFixture(name) {
  return OPERATIONS_FIXTURES[name]();
}
