// Reading scan and assessment states from the API. Pure functions, no I/O.
//
// Sources (see the report for the branches they come from):
// - scan `status` values (backend/src/lib/constants.js SCAN_STATUSES);
// - `reasoning.code === "rate_limited"`, `reasoning.limit_kind`, `reasoning.retry_after` written by
//   the engine when it defers a scan after a provider limit (engine db.defer_scan_after_rate_limit);
// - `statusSummary.latestError.knownError.key` and `statusSummary.canResume` (backend repo.js);
// - `incomplete_units` / `analysis_complete` (backend serialize.js scanAnalysisOutcome).

export const ACTIVE_SCAN_STATUSES = new Set(['queued', 'pending', 'prewarming_cache', 'running', 'post_processing']);
export const GRACEFUL_PAUSE_STATUSES = new Set(['prewarming_cache', 'running', 'post_processing']);
export const STOPPABLE_SCAN_STATUSES = new Set(['queued', 'pending', 'rate_limited']);

// Provider safety-policy blocks. Never retried and never resubmitted by the campaign runner.
const POLICY_KEYS = new Set(['openai_cyber_access_blocked']);
const POLICY_RE =
  /cyber_safety_blocked|cybersecurity safety policy|flagged these tasks as unauthorized|safety polic(?:y|ies)|usage polic(?:y|ies)|content polic(?:y|ies)|policy violation/i;
// Failures that may succeed when simply tried again later.
const TRANSIENT_KEYS = new Set([
  'provider_network_error',
  'provider_throttled',
  'model_capacity',
  'subagent_limited',
  'model_process_error',
  'engine_storage_full',
]);
const TRANSIENT_RE =
  /diagnostic: (?:network_error|provider_throttled|model_capacity|subagent_limited|model_process_error|timeout)|no space left on device/i;
// Account, credit or sign-in limits: an operator has to act (wait for a reset, add credit, sign in).
const LIMIT_KEYS = new Set([
  'account_quota_limited',
  'openrouter_key_limit_exceeded',
  'openrouter_credit_or_token_limit',
  'claude_reconnect_required',
]);
const LIMIT_RE = /diagnostic: (?:account_quota_limited|rate_limited)|usage limit|quota exhausted|reconnect/i;

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function scanErrorTexts(scan) {
  const reasoning = isObject(scan?.reasoning) ? scan.reasoning : {};
  const summary = isObject(scan?.statusSummary) ? scan.statusSummary : {};
  const texts = [reasoning.error, reasoning.message, summary.latestError?.message].filter(
    (value) => typeof value === 'string' && value
  );
  const keys = [summary.latestError?.knownError?.key].filter(Boolean);
  return { texts, keys };
}

/** 'policy' | 'limit' | 'transient' | 'other' for a failure described by error texts and known-error keys. */
export function failureClass({ texts = [], keys = [] }) {
  const joined = texts.join('\n');
  if (keys.some((key) => POLICY_KEYS.has(key)) || POLICY_RE.test(joined)) return 'policy';
  if (keys.some((key) => LIMIT_KEYS.has(key)) || LIMIT_RE.test(joined)) return 'limit';
  if (keys.some((key) => TRANSIENT_KEYS.has(key)) || TRANSIENT_RE.test(joined)) return 'transient';
  return 'other';
}

/** A short, single-line error for logs and the summary. */
export function shortError(texts) {
  const first = texts.find(Boolean);
  if (!first) return null;
  return String(first).split(/\s+/).join(' ').slice(0, 300);
}

/**
 * Whether the scan's analysis is known to be complete:
 * 'complete' | 'incomplete' | 'unknown' (the API did not report it).
 */
export function scanCompleteness(scan) {
  if (!Array.isArray(scan?.incomplete_units)) return 'unknown';
  if (scan.incomplete_units.length > 0 || scan.analysis_complete !== true) return 'incomplete';
  return 'complete';
}

export function classifyScan(scan) {
  const status = String(scan?.status || 'unknown');
  const reasoning = isObject(scan?.reasoning) ? scan.reasoning : {};
  const errors = scanErrorTexts(scan);
  const result = {
    status,
    kind: 'active',
    failure: null,
    completeness: null,
    error: null,
    limitKind: null,
    retryAfter: null,
    canResume: Boolean(scan?.statusSummary?.canResume),
  };
  if (ACTIVE_SCAN_STATUSES.has(status)) return result;
  if (status === 'rate_limited') {
    result.kind = 'rate_limited';
    result.limitKind = typeof reasoning.limit_kind === 'string' ? reasoning.limit_kind : 'rate_limited';
    result.retryAfter = typeof reasoning.retry_after === 'string' ? reasoning.retry_after : null;
    return result;
  }
  if (status === 'paused') {
    result.kind = 'paused';
    return result;
  }
  if (status === 'completed') {
    result.kind = 'completed';
    result.completeness = scanCompleteness(scan);
    return result;
  }
  if (status === 'failed' || status === 'stopped') {
    result.kind = status;
    result.failure = errors.texts.length || errors.keys.length ? failureClass(errors) : 'other';
    result.error = shortError(errors.texts);
    return result;
  }
  result.kind = 'unknown';
  return result;
}

/** Refused units recorded on a scan (the engine handled them; the runner never retries them). */
export function refusedUnits(scan) {
  return (Array.isArray(scan?.incomplete_units) ? scan.incomplete_units : []).filter(
    (unit) => unit?.status === 'refused'
  );
}

export function classifyAssessmentFailure(assessment) {
  const texts = [assessment?.error].filter((value) => typeof value === 'string' && value);
  return { failure: failureClass({ texts }), error: shortError(texts) };
}

const USAGE_KEYS = [
  'input_tokens',
  'output_tokens',
  'cache_creation_input_tokens',
  'cache_read_input_tokens',
  'cached_input_tokens',
  'reasoning_output_tokens',
  'total_tokens',
  'total_cost_usd',
  'web_search_requests',
  'web_fetch_requests',
];

/** Sum the `usage` blocks of `attempt_finished` audit events (engine job_audit.summarize_usage). */
export function sumAuditUsage(events) {
  const totals = { attempts: 0, attemptsWithUsage: 0 };
  for (const key of USAGE_KEYS) totals[key] = 0;
  for (const event of events) {
    if (event?.event !== 'attempt_finished') continue;
    totals.attempts += 1;
    const usage = isObject(event.payload?.usage) ? event.payload.usage : null;
    if (!usage) continue;
    totals.attemptsWithUsage += 1;
    for (const key of USAGE_KEYS) {
      const value = Number(usage[key]);
      if (Number.isFinite(value)) totals[key] += value;
    }
  }
  return totals;
}
