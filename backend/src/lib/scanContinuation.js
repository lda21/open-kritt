// Continuing a scan that its job limit cut (POST /api/scans/:id/continue).
//
// When a scan uses up its jobLimit while analysis units are still waiting, the engine lists
// them as `not_started` in scan.reasoning.incomplete_units and either stops the scan or, with
// configuration.job_limit_action "complete", finishes it `completed`. The units are not stored
// as jobs: the engine derives them again from the stored step results whenever the scan runs.
// Continuing therefore only raises the limit and returns the scan to `pending`: completed units
// are never started again, units given up after their retries (or refused by the provider) stay
// given up, and post-processing afterwards handles only the findings that are still undecided.
//
// Units started by the continuation can produce further units (a traced flow is investigated by
// the next workflow depth), so the number of jobs is estimated from what the scan's own steps
// produced so far. Fan-out is only discovered as units run, so such an estimate can undershoot:
// the preview says so (remainingWork), and a continuation can instead run to completion under a
// hard cap ({runToCompletion: true, maxJobs}): the job limit becomes the cap and the scan runs
// until no work remains or the cap is reached, whichever comes first. The engine already stops a
// scan only when no work remains or the limit is reached, so both modes set the job limit; the
// mode is recorded on the continuation entry.

export const JOB_LIMIT_CODE = 'job_limit_reached';
export const CONTINUABLE_SCAN_STATUSES = Object.freeze(['completed', 'stopped']);
export const MAX_CONTINUATIONS_KEPT = 50;
export const CONTINUATION_MODES = Object.freeze({ jobLimit: 'job_limit', runToCompletion: 'run_to_completion' });
// remainingWork of an estimate: how much of the work a continuation would do is known now.
export const REMAINING_WORK = Object.freeze({ known: 'known', estimated: 'estimated', unknown: 'unknown' });

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function stepLabelOf(unitId) {
  const text = String(unitId ?? '');
  const index = text.lastIndexOf('#');
  return index > 0 ? text.slice(0, index) : null;
}

/** The `unit_retries` history of scan.reasoning (written by the retry-failed-units action), to keep. */
export function keptUnitRetries(scan) {
  const reasoning = isObject(scan?.reasoning) ? scan.reasoning : {};
  const retries = Array.isArray(reasoning.unit_retries) ? reasoning.unit_retries.filter(isObject) : [];
  return retries.length ? { unit_retries: retries } : {};
}

/** The job-limit outcome of a scan, from scan.reasoning (null when no limit cut its analysis). */
export function jobLimitOutcome(scan) {
  const reasoning = isObject(scan?.reasoning) ? scan.reasoning : {};
  const continuations = Array.isArray(reasoning.continuations) ? reasoning.continuations.filter(isObject) : [];
  if (reasoning.code !== JOB_LIMIT_CODE) {
    return continuations.length ? { reached: false, notStarted: 0, continuable: false, continuations } : null;
  }
  const units = Array.isArray(reasoning.incomplete_units) ? reasoning.incomplete_units.filter(isObject) : [];
  const notStartedUnits = units.filter((unit) => unit.status === 'not_started');
  const bySteps = new Map();
  for (const unit of notStartedUnits) {
    const stepId = unit.step_id == null ? null : String(unit.step_id);
    const stepName = unit.step_name ?? stepLabelOf(unit.unit_id);
    const key = stepId ?? `name:${stepName ?? ''}`;
    const entry = bySteps.get(key) ?? {
      stepId,
      stepName: stepName ?? null,
      depth: Number.isInteger(unit.depth) ? unit.depth : null,
      count: 0,
    };
    entry.count += 1;
    bySteps.set(key, entry);
  }
  return {
    reached: true,
    limit: Number.isInteger(reasoning.limit) ? reasoning.limit : (scan.jobLimit ?? null),
    used: Number.isInteger(reasoning.used) ? reasoning.used : (scan.jobsStarted ?? 0),
    notStarted: notStartedUnits.length,
    notStartedBySteps: [...bySteps.values()],
    continuable: CONTINUABLE_SCAN_STATUSES.includes(scan.status) && notStartedUnits.length > 0,
    continuations,
  };
}

/**
 * Estimate the analysis jobs a continuation starts. Pure.
 *
 * steps: [{id, name, depth, consumeAll}] of the workflow; stepStats: {[stepId]: {completedJobs, results}}
 * (step_results rows the step's completed jobs produced); notStartedBySteps from jobLimitOutcome.
 * A unit at depth d costs 1 job plus, per result it is expected to produce, one job per step
 * at depth d + 1 that takes results one at a time, and so on. Steps that consume all results of
 * the previous depth run once and are counted once.
 */
export function estimateContinuationJobs({ steps = [], stepStats = {}, notStartedBySteps = [] }) {
  const depths = [...new Set(steps.map((step) => step.depth))].sort((a, b) => a - b);
  const byDepth = new Map(depths.map((depth) => [depth, steps.filter((step) => step.depth === depth)]));
  const fanOut = new Map();
  for (const depth of depths) {
    let completed = 0;
    let results = 0;
    for (const step of byDepth.get(depth)) {
      completed += Number(stepStats[String(step.id)]?.completedJobs ?? 0);
      results += Number(stepStats[String(step.id)]?.results ?? 0);
    }
    fanOut.set(depth, completed > 0 ? results / completed : null);
  }
  const memo = new Map();
  const costFrom = (depth) => {
    if (memo.has(depth)) return memo.get(depth);
    const next = depths.find((value) => value > depth);
    let cost = { jobs: 1, unknown: false, extrapolated: false };
    if (next !== undefined) {
      const perUnitSteps = byDepth.get(next).filter((step) => !step.consumeAll).length;
      const factor = fanOut.get(depth);
      if (perUnitSteps > 0) {
        if (factor === null) {
          cost = { jobs: 1, unknown: true, extrapolated: true };
        } else {
          const child = costFrom(next);
          // Further units follow from results these units have not produced yet: extrapolated.
          cost = { jobs: 1 + factor * perUnitSteps * child.jobs, unknown: child.unknown, extrapolated: true };
        }
      } else if (byDepth.get(next).length > 0) {
        // A step that takes every result of this depth runs once more; not counted per unit.
        cost = { ...cost, extrapolated: true };
      }
    }
    memo.set(depth, cost);
    return cost;
  };
  const stepDepth = new Map(steps.map((step) => [String(step.id), step.depth]));
  const stepByName = new Map(steps.map((step) => [step.name, step.depth]));
  let jobs = 0;
  let unknown = false;
  let extrapolated = false;
  const perStep = [];
  for (const entry of notStartedBySteps) {
    const depth =
      entry.depth ??
      (entry.stepId != null ? stepDepth.get(String(entry.stepId)) : undefined) ??
      stepByName.get(entry.stepName);
    if (depth === undefined || depth === null) {
      unknown = true;
      extrapolated = true;
      jobs += entry.count;
      perStep.push({ ...entry, depth: null, estimatedJobs: entry.count, unknown: true });
      continue;
    }
    const cost = costFrom(depth);
    jobs += entry.count * cost.jobs;
    unknown = unknown || cost.unknown;
    extrapolated = extrapolated || cost.extrapolated;
    perStep.push({ ...entry, depth, estimatedJobs: Math.ceil(entry.count * cost.jobs), unknown: cost.unknown });
  }
  const lowerBound = notStartedBySteps.reduce((sum, entry) => sum + entry.count, 0);
  const remainingWork = unknown
    ? REMAINING_WORK.unknown
    : extrapolated
      ? REMAINING_WORK.estimated
      : REMAINING_WORK.known;
  return {
    estimatedJobs: Math.ceil(jobs),
    lowerBound,
    unknown,
    remainingWork,
    note: remainingWorkNote(remainingWork, lowerBound),
    fanOut: depths.map((depth) => ({ depth, resultsPerJob: fanOut.get(depth) })),
    perStep,
  };
}

function remainingWorkNote(remainingWork, lowerBound) {
  if (remainingWork === REMAINING_WORK.known) {
    return `The ${lowerBound} units left unstarted are the whole remaining work: they lead to no further units.`;
  }
  const runtime =
    'The units left unstarted lead to further units that are only discovered as they run, ' +
    'so the remaining work is not known in advance.';
  if (remainingWork === REMAINING_WORK.unknown) {
    return (
      `Remaining work is unknown: at least ${lowerBound} jobs. ${runtime} Some steps have produced no ` +
      'results yet, so their fan-out cannot be estimated. Run to completion with a hard cap rather than ' +
      'guessing a job limit.'
    );
  }
  return (
    `${runtime} The estimate extrapolates the results per job this scan has produced so far and can be low; ` +
    'to avoid continuing again, run to completion with a hard cap.'
  );
}

/**
 * Decide a continue request. Returns {kind: 'conflict', error} or {kind: 'ok', data} with the
 * scan update: the raised limit, status `pending` and reasoning reduced to its continuation
 * history (the engine records the outcome of the continued run again).
 */
export function planScanContinuation({
  scan,
  jobLimit,
  runningJobs = 0,
  now = new Date(),
  mode = CONTINUATION_MODES.jobLimit,
}) {
  const outcome = jobLimitOutcome(scan);
  if (!outcome?.reached) {
    return { kind: 'conflict', error: 'This scan was not cut by its job limit, so there is nothing to continue.' };
  }
  if (!CONTINUABLE_SCAN_STATUSES.includes(scan.status)) {
    return { kind: 'conflict', error: `Cannot continue a ${scan.status} scan. Wait until it is completed or stopped.` };
  }
  if (outcome.notStarted === 0) {
    return { kind: 'conflict', error: 'The scan lists no units that were not started.' };
  }
  if (runningJobs > 0) {
    return { kind: 'conflict', error: 'The engine is still writing results for this scan. Try again shortly.' };
  }
  const started = Number(scan.jobsStarted ?? 0);
  if (jobLimit !== null && jobLimit <= started) {
    return {
      kind: 'conflict',
      error:
        mode === CONTINUATION_MODES.runToCompletion
          ? `The cap counts the ${started} jobs already started, so it must be above ${started}.`
          : `Raise the job limit above the ${started} jobs already started (or remove it) to continue.`,
    };
  }
  const entry = {
    at: now.toISOString(),
    mode,
    ...(mode === CONTINUATION_MODES.runToCompletion ? { max_jobs: jobLimit } : {}),
    previous_status: scan.status,
    previous_limit: outcome.limit,
    new_limit: jobLimit,
    jobs_started: started,
    not_started_units: outcome.notStarted,
    not_started_by_step: outcome.notStartedBySteps.map((item) => ({
      step_id: item.stepId,
      step_name: item.stepName,
      depth: item.depth,
      count: item.count,
    })),
  };
  return {
    kind: 'ok',
    entry,
    data: {
      jobLimit,
      status: 'pending',
      lastResumedAt: now,
      reasoning: {
        ...keptUnitRetries(scan),
        continuations: [...outcome.continuations, entry].slice(-MAX_CONTINUATIONS_KEPT),
      },
    },
  };
}
