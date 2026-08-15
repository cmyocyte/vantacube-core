import { useState, useEffect, useRef, useCallback } from 'react';
import { SERVER_URL } from '../config/wagmi';

export interface BatchStats {
  pendingOrders: number;
  totalMatched: number;
  totalSettled: number;
  mevCaptured: string;
  uptime: number;
  serverConnected: boolean;
  lastFetchTime: number;
  /** Change in pendingOrders since last poll */
  pendingDelta: number;
  /** True for ~1.5s after pendingOrders drops (batch just cleared) */
  justCleared: boolean;
  /** From /batch/status — last batch metadata */
  lastBatchAt: number;
  lastBatchOrderCount: number;
  lastBatchMatchCount: number;
  batchIntervalMs: number;
  coprocessorConnected: boolean;
  /** GPU clearing time in milliseconds (if reported by server) */
  lastBatchClearingMs?: number;
}

interface UseBatchStatsReturn {
  stats: BatchStats | null;
  loading: boolean;
  error: string | null;
}

const POLL_INTERVAL = 3000;
const CLEAR_FLASH_DURATION = 1500;

export function useBatchStats(): UseBatchStatsReturn {
  const [stats, setStats] = useState<BatchStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const prevPendingRef = useRef<number>(-1);
  const clearTimerRef = useRef<ReturnType<typeof setTimeout>>();

  const fetchStats = useCallback(async () => {
    try {
      // Fetch both endpoints in parallel
      const [statsRes, batchRes] = await Promise.allSettled([
        fetch(`${SERVER_URL}/stats`),
        fetch(`${SERVER_URL}/batch/status`),
      ]);

      let poolStats = { pendingOrders: 0, totalMatched: 0, totalSettled: 0, mevCaptured: '0', uptime: 0 };
      let batchStatus = { lastBatchAt: 0, lastBatchOrderCount: 0, lastBatchMatchCount: 0, batchIntervalMs: 5000, coprocessorConnected: false, lastBatchClearingMs: undefined as number | undefined };

      if (statsRes.status === 'fulfilled' && statsRes.value.ok) {
        const data = await statsRes.value.json();
        if (data.stats) poolStats = data.stats;
      }

      if (batchRes.status === 'fulfilled' && batchRes.value.ok) {
        const data = await batchRes.value.json();
        batchStatus = {
          lastBatchAt: data.lastBatchAt ?? 0,
          lastBatchOrderCount: data.lastBatchOrderCount ?? 0,
          lastBatchMatchCount: data.lastBatchMatchCount ?? 0,
          batchIntervalMs: data.batchIntervalMs ?? 5000,
          coprocessorConnected: data.coprocessorConnected ?? false,
          lastBatchClearingMs: data.lastBatchClearingMs,
        };
      }

      const prevPending = prevPendingRef.current;
      const pendingDelta = prevPending >= 0 ? poolStats.pendingOrders - prevPending : 0;
      prevPendingRef.current = poolStats.pendingOrders;

      // Detect batch clear: pending dropped by 2+ orders
      const batchJustCleared = pendingDelta < -1;

      setStats(prev => {
        const justCleared = batchJustCleared || (prev?.justCleared ?? false);
        return {
          ...poolStats,
          serverConnected: true,
          lastFetchTime: Date.now(),
          pendingDelta,
          justCleared,
          ...batchStatus,
        };
      });

      // Clear the justCleared flag after flash duration
      if (batchJustCleared) {
        if (clearTimerRef.current) clearTimeout(clearTimerRef.current);
        clearTimerRef.current = setTimeout(() => {
          setStats(prev => prev ? { ...prev, justCleared: false } : null);
        }, CLEAR_FLASH_DURATION);
      }

      setError(null);
      setLoading(false);
    } catch {
      setStats(prev => prev ? { ...prev, serverConnected: false } : null);
      setError('Server unreachable');
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchStats();
    const interval = setInterval(fetchStats, POLL_INTERVAL);
    return () => {
      clearInterval(interval);
      if (clearTimerRef.current) clearTimeout(clearTimerRef.current);
    };
  }, [fetchStats]);

  return { stats, loading, error };
}
