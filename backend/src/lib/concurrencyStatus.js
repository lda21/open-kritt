import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';

import { sanitizeOperationsStatus, staleAfterSeconds } from './operationsStatus.js';
import { ENGINE_RUNTIME_CONFIG_PATH } from './runtimeSettings.js';

// The engine writes this file next to its live runtime config every
// ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS (see engine concurrency_monitor.py).
export const ENGINE_CONCURRENCY_STATUS_PATH =
  process.env.OPEN_KRITT_ENGINE_CONCURRENCY_STATUS_PATH ||
  join(dirname(ENGINE_RUNTIME_CONFIG_PATH), 'concurrency-status.json');

// Used when the engine does not report its interval; otherwise three intervals (see staleAfterSeconds).
export const CONCURRENCY_STATUS_STALE_SECONDS = 600;

export async function readConcurrencyStatus({ statusPath = ENGINE_CONCURRENCY_STATUS_PATH, now = Date.now() } = {}) {
  let text;
  try {
    text = await readFile(statusPath, 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT') return { available: false, reason: 'not_reported' };
    throw error;
  }
  let status;
  try {
    status = JSON.parse(text);
  } catch {
    return { available: false, reason: 'unreadable' };
  }
  if (!status || typeof status !== 'object' || Array.isArray(status)) {
    return { available: false, reason: 'unreadable' };
  }
  const reportedAt = Date.parse(status.timestamp);
  const ageSeconds = Number.isFinite(reportedAt) ? Math.max(0, (now - reportedAt) / 1000) : null;
  const staleAfter = staleAfterSeconds(status);
  return {
    available: true,
    stale: ageSeconds === null || ageSeconds > staleAfter,
    ageSeconds,
    staleAfterSeconds: staleAfter,
    // Never pass the raw file through: only known sections, without identifiers or paths.
    status: sanitizeOperationsStatus(status),
  };
}
