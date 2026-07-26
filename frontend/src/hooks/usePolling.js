import { useCallback, useEffect, useRef, useState } from 'react';
import { POLL_INTERVAL_MS, POLL_TIMEOUT_MS } from '../utils/constants';

/**
 * Shared polling hook used by Scans and Findings pages.
 *
 * @param {() => Promise<void>} fetchFn — async function to call every tick
 * @param {number} [interval] — ms between ticks (default: POLL_INTERVAL_MS)
 * @param {number} [timeout]  — ms before auto-stop   (default: POLL_TIMEOUT_MS)
 * @returns {{ polling, startPolling, stopPolling }}
 */
export default function usePolling(
  fetchFn,
  interval = POLL_INTERVAL_MS,
  timeout = POLL_TIMEOUT_MS,
) {
  const [polling, setPolling] = useState(false);
  const intervalRef = useRef(null);
  const timeoutRef  = useRef(null);

  const stopPolling = useCallback(() => {
    clearInterval(intervalRef.current);
    clearTimeout(timeoutRef.current);
    intervalRef.current = null;
    timeoutRef.current  = null;
    setPolling(false);
  }, []);

  const startPolling = useCallback(() => {
    stopPolling();
    setPolling(true);
    intervalRef.current = setInterval(() => fetchFn(true), interval);
    timeoutRef.current  = setTimeout(stopPolling, timeout);
  }, [fetchFn, interval, timeout, stopPolling]);

  useEffect(() => stopPolling, [stopPolling]);

  return { polling, startPolling, stopPolling };
}
