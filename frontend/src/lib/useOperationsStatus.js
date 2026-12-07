import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../api/client.js';
import { OPERATIONS_POLL_MS } from './operations.js';

// Polls GET /api/operations every `pollMs` while the tab is visible, refreshes as
// soon as it becomes visible again, and keeps the last good response when a
// refresh fails (the page shows the failure and how old the figures are).
export function useOperationsStatus({ pollMs = OPERATIONS_POLL_MS, fetcher = api.operations } = {}) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [fetchedAt, setFetchedAt] = useState(null);
  const [loading, setLoading] = useState(true);
  const inFlight = useRef(false);
  const mounted = useRef(true);

  const refresh = useCallback(async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    try {
      const response = await fetcher();
      if (!mounted.current) return;
      setData(response);
      setError(null);
      setFetchedAt(Date.now());
    } catch (err) {
      if (mounted.current) setError(err);
    } finally {
      inFlight.current = false;
      if (mounted.current) setLoading(false);
    }
  }, [fetcher]);

  useEffect(() => {
    mounted.current = true;
    refresh();
    const id = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      refresh();
    }, pollMs);
    const onVisible = () => {
      if (!document.hidden) refresh();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      mounted.current = false;
      clearInterval(id);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [refresh, pollMs]);

  return { data, error, fetchedAt, loading, refresh };
}

// A clock that ticks once per second while the tab is visible (for countdowns and "updated N s ago").
export function useSecondClock() {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => {
      if (typeof document === 'undefined' || !document.hidden) setNow(Date.now());
    }, 1000);
    return () => clearInterval(id);
  }, []);
  return now;
}
