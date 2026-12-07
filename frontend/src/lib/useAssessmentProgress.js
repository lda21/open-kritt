import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../api/client.js';
import {
  AUDIT_MAX_PAGES_PER_REFRESH,
  AUDIT_PAGE_LIMIT,
  LEGACY_STORAGE_PREFIXES,
  PROGRESS_POLL_MS,
  addAuditEvents,
  addSample,
  auditCursor,
  countedMembers,
  emptyTimeline,
  operationsScanRows,
  overallProgress,
  parseStoredProgress,
  scanProgressRows,
  storageKey,
} from './assessmentProgress.js';

const TERMINAL_SCAN = new Set(['completed', 'failed', 'stopped']);

function readStored(id) {
  try {
    // Earlier versions kept a timeline without job starts; it is read again from the audit log.
    if (typeof localStorage !== 'undefined') {
      for (const prefix of LEGACY_STORAGE_PREFIXES) localStorage.removeItem(`${prefix}${id}`);
    }
    const text = typeof localStorage === 'undefined' ? null : localStorage.getItem(storageKey(id));
    return text ? parseStoredProgress(text) : { timeline: emptyTimeline(), samples: [] };
  } catch {
    return { timeline: emptyTimeline(), samples: [] };
  }
}

function writeStored(id, value) {
  try {
    if (typeof localStorage !== 'undefined') localStorage.setItem(storageKey(id), JSON.stringify(value));
  } catch {
    /* storage full or blocked: the section still works, history is just not kept */
  }
}

/** Whether this browser kept a timeline for the assessment from an earlier visit. */
export function hasStoredTimeline(id) {
  return Object.keys(readStored(id).timeline.buckets || {}).length > 0;
}

// Audit event streams read per source: finished jobs, and attempt starts (for when jobs began).
const AUDIT_STREAMS = [
  { suffix: '', event: 'job_finished' },
  { suffix: ':starts', event: 'attempt_started' },
];

// Reads every page of one event type after the source's cursor (bounded per refresh).
async function readAuditSource(fetchPage, event, cursor) {
  const events = [];
  let next = cursor;
  for (let page = 0; page < AUDIT_MAX_PAGES_PER_REFRESH; page += 1) {
    const response = await fetchPage({ event, limit: AUDIT_PAGE_LIMIT, order: 'asc', cursor: next });
    events.push(...(response?.items || []));
    if (!response?.nextCursor) return { events, more: false };
    next = response.nextCursor;
  }
  return { events, more: true };
}

/**
 * Progress data for the assessment page. Refreshes every PROGRESS_POLL_MS while `active`
 * (and the tab is visible); otherwise once. The job-audit timeline is read only when
 * `history` is true. Read-only: it only calls GET endpoints.
 */
export function useAssessmentProgress(assessment, { active, history }) {
  const id = assessment?.id ?? null;
  const [stored, setStored] = useState(() => ({
    id,
    ...(id ? readStored(id) : { timeline: emptyTimeline(), samples: [] }),
  }));
  const [scanDetails, setScanDetails] = useState({});
  const [operations, setOperations] = useState(null);
  const [updatedAt, setUpdatedAt] = useState(null);
  const [error, setError] = useState(null);
  const [backfilling, setBackfilling] = useState(false);
  const [auditFailed, setAuditFailed] = useState(false);
  const latest = useRef({ assessment, stored, scanDetails, history });
  latest.current = { assessment, stored, scanDetails, history };
  const inFlight = useRef(false);
  const mounted = useRef(true);
  const finishedSources = useRef(new Set());

  useEffect(() => {
    if (!id) return;
    setStored({ id, ...readStored(id) });
    setScanDetails({});
    finishedSources.current = new Set();
  }, [id]);

  const refresh = useCallback(async () => {
    const current = latest.current;
    if (inFlight.current || !current.assessment) return;
    inFlight.current = true;
    try {
      const target = current.assessment;
      const members = countedMembers(target);
      // Scans that finished do not change; read them once.
      const toFetch = members.filter(
        (member) => !(TERMINAL_SCAN.has(current.scanDetails[member.id]?.status) && TERMINAL_SCAN.has(member.status))
      );
      const [scanResults, opsResult] = await Promise.all([
        Promise.allSettled(toFetch.map((member) => api.scan(member.id))),
        active ? api.operations().catch(() => null) : Promise.resolve(null),
      ]);
      if (!mounted.current) return;
      const details = { ...current.scanDetails };
      let failures = 0;
      scanResults.forEach((result, index) => {
        if (result.status === 'fulfilled' && result.value) details[toFetch[index].id] = result.value;
        else failures += 1;
      });
      setScanDetails(details);
      setOperations(opsResult);

      // After a route change the state may still hold the previous assessment's history.
      const own = current.stored.id === target.id ? current.stored : readStored(target.id);
      let { timeline, samples } = own;
      if (current.history) {
        const owners = [
          ...members.map((member) => ({
            key: `scan:${member.id}`,
            fetchPage: (params) => api.scanAuditEvents(member.id, params),
            terminal: TERMINAL_SCAN.has(details[member.id]?.status),
          })),
          {
            key: `assessment:${target.id}`,
            fetchPage: (params) => api.assessmentAuditEvents(target.id, params),
            terminal: !active,
          },
        ];
        const sources = owners.flatMap((owner) =>
          AUDIT_STREAMS.map((stream) => ({ ...owner, key: `${owner.key}${stream.suffix}`, event: stream.event }))
        );
        let more = false;
        let auditError = false;
        for (const source of sources) {
          if (finishedSources.current.has(source.key)) continue;
          try {
            const result = await readAuditSource(source.fetchPage, source.event, auditCursor(timeline, source.key));
            timeline = addAuditEvents(timeline, source.key, result.events, { now: Date.now() });
            more = more || result.more;
            const settled = (timeline.sources[source.key]?.recent || []).length === 0;
            if (source.terminal && !result.more && settled) finishedSources.current.add(source.key);
          } catch {
            auditError = true;
          }
          if (!mounted.current) return;
        }
        setBackfilling(more);
        setAuditFailed(auditError);
      }

      const rows = scanProgressRows(target, details, operationsScanRows(opsResult));
      const overall = overallProgress(target, rows);
      if (active && overall.jobs.detailsMissing === 0) {
        samples = addSample(samples, {
          at: Date.now(),
          done: overall.jobs.done,
          failed: overall.jobs.failed,
          remaining: overall.jobs.running + overall.jobs.waiting,
          partial: overall.jobs.waitingUnknown > 0,
        });
      }
      setStored({ id: target.id, timeline, samples });
      writeStored(target.id, { timeline, samples });
      setUpdatedAt(Date.now());
      setError(failures ? new Error(`${failures} member scan${failures === 1 ? '' : 's'} could not be read.`) : null);
    } catch (failure) {
      if (mounted.current) setError(failure);
    } finally {
      inFlight.current = false;
    }
  }, [active]);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // First load, and again whenever the history is switched on.
  useEffect(() => {
    if (id) refresh();
  }, [id, history, refresh]);

  useEffect(() => {
    if (!active || !id) return undefined;
    const timer = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      refresh();
    }, PROGRESS_POLL_MS);
    const onVisible = () => {
      if (!document.hidden) refresh();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [active, id, refresh]);

  return {
    scanDetails,
    operations,
    timeline: stored.id === id ? stored.timeline : emptyTimeline(),
    samples: stored.id === id ? stored.samples : [],
    updatedAt,
    error,
    backfilling,
    auditFailed,
    refresh,
  };
}
