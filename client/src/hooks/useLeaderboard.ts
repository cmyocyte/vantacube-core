/**
 * useLeaderboard — Fetch and maintain the PnL leaderboard.
 *
 * Polls GET /perp/leaderboard every 15s and listens for real-time
 * LeaderboardUpdate WebSocket events to patch entries in-place.
 */

import { useState, useEffect, useCallback, useRef } from 'react';
import { SERVER_URL } from '../config/wagmi';

export interface LeaderboardEntry {
  address: string;
  totalProfit: number;
  totalLoss: number;
  netPnl: number;
  tradesClosed: number;
  winRate: number;
  tradesWon: number;
  lastTradeAt: number;
}

interface LeaderboardResponse {
  success: boolean;
  entries: LeaderboardEntry[];
  totalTraders: number;
}

interface LeaderboardEntryResponse {
  success: boolean;
  entry?: LeaderboardEntry;
  error?: string;
}

export function useLeaderboard(limit = 100) {
  const [entries, setEntries] = useState<LeaderboardEntry[]>([]);
  const [totalTraders, setTotalTraders] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const entriesRef = useRef(entries);
  entriesRef.current = entries;

  const fetchLeaderboard = useCallback(async () => {
    try {
      const res = await fetch(`${SERVER_URL}/perp/leaderboard?limit=${limit}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data: LeaderboardResponse = await res.json();
      if (data.success) {
        setEntries(data.entries);
        setTotalTraders(data.totalTraders);
        setError(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to fetch leaderboard');
    } finally {
      setLoading(false);
    }
  }, [limit]);

  // Initial fetch + polling every 15s
  useEffect(() => {
    fetchLeaderboard();
    const interval = setInterval(fetchLeaderboard, 15_000);
    return () => clearInterval(interval);
  }, [fetchLeaderboard]);

  return { entries, totalTraders, loading, error, refetch: fetchLeaderboard };
}

export async function fetchLeaderboardEntry(address: string): Promise<LeaderboardEntry | null> {
  try {
    const res = await fetch(`${SERVER_URL}/perp/leaderboard/${encodeURIComponent(address)}`);
    if (!res.ok) return null;
    const data: LeaderboardEntryResponse = await res.json();
    return data.success && data.entry ? data.entry : null;
  } catch {
    return null;
  }
}
