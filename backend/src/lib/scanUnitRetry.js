// Retrying analysis units a scan gave up on (POST /api/scans/:id/retry-failed-units).
//
// A unit job that fails after its retries is recorded with metadata phase `unit_failed` and the
// scan moves on; the engine treats such a unit as finished (with no output) and never queues it
// again. A unit the provider refused is recorded `unit_refused` the same way. Retrying marks the
// `unit_failed` rows of eligible units `superseded`, so the engine no longer counts them as given up
// and queues those units again when the scan runs; their earlier rows stay as history.
//
// Never retried (the provider-refusal policy: no retry on refusal):
// * a unit with any `unit_refused` row;
// * a unit with any attempt row whose error mentions `cyber_safety_blocked`.
// A unit that completed since is not a failure and is not touched.

export const UNIT_FAILED_PHASE = 'unit_failed';
export const UNIT_REFUSED_PHASE = 'unit_refused';
export const SUPERSEDED_PHASE = 'superseded';
export const CYBER_SAFETY_MARKER = 'cyber_safety_blocked';
export const RETRYABLE_SCAN_STATUSES = Object.freeze(['completed', 'stopped']);
export const MAX_UNIT_RETRIES_KEPT = 50;

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Units of a scan (one row per job key) that have a `unit_failed` row and no completed row:
 * {stepId, stepName, depth, prevId, prevTable, repeatRun, refused, cyberSafetyBlocked, attempts, error}.
 */
export async function loadGivenUpUnits(db, scanId) {
  const rows = await db.$queryRaw`
    SELECT m.step_id AS "stepId",
           max(s.name) AS "stepName",
           max(s.depth) AS depth,
           coalesce(m.prev_id, 0) AS "prevId",
           m.prev_table AS "prevTable",
           coalesce(m.repeat_run, 1) AS "repeatRun",
           bool_or(m.phase = ${UNIT_REFUSED_PHASE}) AS refused,
           bool_or(coalesce(m.error, '') LIKE ${`%${CYBER_SAFETY_MARKER}%`}) AS "cyberSafetyBlocked",
           count(*) FILTER (WHERE m.status = 'failed')::int AS attempts,
           (array_agg(m.error ORDER BY m.id DESC) FILTER (WHERE m.error IS NOT NULL))[1] AS error
    FROM workflows.step_metadata m
    LEFT JOIN public.steps s ON s.id = m.step_id
    WHERE m.scan_id = ${scanId} AND coalesce(m.kind, 'step') = 'step'
    GROUP BY m.step_id, coalesce(m.prev_id, 0), m.prev_table, coalesce(m.repeat_run, 1)
    HAVING bool_or(m.status = 'failed' AND m.phase IN (${UNIT_FAILED_PHASE}, ${UNIT_REFUSED_PHASE}))
       AND NOT bool_or(m.status = 'completed')
    ORDER BY m.step_id, coalesce(m.prev_id, 0)`;
  return rows.map((row) => ({
    ...row,
    stepId: String(row.stepId),
    prevId: String(row.prevId),
    depth: row.depth == null ? null : Number(row.depth),
    refused: Boolean(row.refused),
    cyberSafetyBlocked: Boolean(row.cyberSafetyBlocked),
  }));
}

/** Split given-up units into those a retry runs again and those it never touches. Pure. */
export function classifyGivenUpUnits(units) {
  const retryable = [];
  const refused = [];
  for (const unit of units) {
    if (unit.refused || unit.cyberSafetyBlocked) refused.push(unit);
    else retryable.push(unit);
  }
  const bySteps = new Map();
  for (const unit of retryable) {
    const entry = bySteps.get(unit.stepId) ?? {
      stepId: unit.stepId,
      stepName: unit.stepName,
      depth: unit.depth,
      count: 0,
    };
    entry.count += 1;
    bySteps.set(unit.stepId, entry);
  }
  return { retryable, refused, retryableBySteps: [...bySteps.values()] };
}

/**
 * Decide a retry request. Returns {kind: 'conflict', error} or {kind: 'ok', data, entry} with the scan
 * update. `jobLimit` optionally sets a new limit for the units the retried ones lead to; when the limit
 * is reached again, the scan lists the units left unstarted and can be continued.
 */
export function planUnitRetry({ scan, units, jobLimit, runningJobs = 0, now = new Date() }) {
  if (!RETRYABLE_SCAN_STATUSES.includes(scan.status)) {
    return {
      kind: 'conflict',
      error: `Cannot retry units of a ${scan.status} scan. Wait until it is completed or stopped.`,
    };
  }
  if (runningJobs > 0) {
    return { kind: 'conflict', error: 'The engine is still writing results for this scan. Try again shortly.' };
  }
  const { retryable, refused, retryableBySteps } = classifyGivenUpUnits(units);
  if (!retryable.length) {
    return {
      kind: 'conflict',
      error: refused.length
        ? 'Every unit the scan gave up on was refused by the provider; refused units are never retried.'
        : 'The scan has no failed units to retry.',
    };
  }
  // A retried unit keeps the job slot it used before (the engine counts each unit once against the
  // limit); only units it leads to need room. A new limit may not go below the jobs already started.
  const started = Number(scan.jobsStarted ?? 0);
  const limit = jobLimit === undefined ? (scan.jobLimit ?? null) : jobLimit;
  if (jobLimit !== undefined && jobLimit !== null && jobLimit < started) {
    return {
      kind: 'conflict',
      error: `The job limit counts the ${started} jobs already started, so it cannot be below ${started}.`,
    };
  }
  const reasoning = isObject(scan.reasoning) ? scan.reasoning : {};
  const history = Array.isArray(reasoning.unit_retries) ? reasoning.unit_retries.filter(isObject) : [];
  const entry = {
    at: now.toISOString(),
    previous_status: scan.status,
    previous_limit: scan.jobLimit ?? null,
    new_limit: limit,
    jobs_started: started,
    retried_units: retryable.length,
    not_retried_refused_units: refused.length,
    retried_by_step: retryableBySteps.map((item) => ({
      step_id: item.stepId,
      step_name: item.stepName,
      depth: item.depth,
      count: item.count,
    })),
  };
  const continuations = Array.isArray(reasoning.continuations) ? reasoning.continuations.filter(isObject) : [];
  return {
    kind: 'ok',
    entry,
    retryable,
    data: {
      ...(jobLimit === undefined ? {} : { jobLimit }),
      status: 'pending',
      lastResumedAt: now,
      // The engine records the outcome of the run again; the histories stay.
      reasoning: {
        ...(continuations.length ? { continuations } : {}),
        unit_retries: [...history, entry].slice(-MAX_UNIT_RETRIES_KEPT),
      },
    },
  };
}

/** Mark the `unit_failed` rows of `units` superseded, so the engine queues the units again. */
export async function supersedeGivenUpUnits(tx, scanId, units) {
  let updated = 0;
  for (const unit of units) {
    updated += await tx.$executeRaw`
      UPDATE workflows.step_metadata m
      SET phase = ${SUPERSEDED_PHASE}, updated_at = now()
      WHERE m.scan_id = ${scanId}
        AND coalesce(m.kind, 'step') = 'step'
        AND m.status = 'failed'
        AND m.phase = ${UNIT_FAILED_PHASE}
        AND m.step_id = ${BigInt(unit.stepId)}
        AND coalesce(m.prev_id, 0) = ${BigInt(unit.prevId)}
        AND m.prev_table IS NOT DISTINCT FROM ${unit.prevTable ?? null}::text
        AND coalesce(m.repeat_run, 1) = ${Number(unit.repeatRun)}
        AND NOT EXISTS (
          SELECT 1 FROM workflows.step_metadata r
          WHERE r.scan_id = m.scan_id
            AND coalesce(r.kind, 'step') = 'step'
            AND r.step_id = m.step_id
            AND coalesce(r.prev_id, 0) = coalesce(m.prev_id, 0)
            AND r.prev_table IS NOT DISTINCT FROM m.prev_table
            AND coalesce(r.repeat_run, 1) = coalesce(m.repeat_run, 1)
            AND (r.phase = ${UNIT_REFUSED_PHASE} OR coalesce(r.error, '') LIKE ${`%${CYBER_SAFETY_MARKER}%`})
        )`;
  }
  return updated;
}
