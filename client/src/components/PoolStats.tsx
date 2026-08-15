import { useState, useEffect } from 'react';
import type { ActivityBucket } from '../hooks/useActivityHistory';

interface PoolStatsProps {
  serverUrl: string;
  activityBuckets?: ActivityBucket[];
}

interface PoolStatsData {
  pendingOrders: number;
  totalMatched: number;
  totalSettled: number;
  mevCaptured: string;
  uptime: number;
  updatedAt: number;
}

const PAIRS = ['SOL/USDC', 'SOL/USDT', 'USDC/USDT'] as const;

export function PoolStats({ serverUrl, activityBuckets }: PoolStatsProps) {
  const [stats, setStats] = useState<PoolStatsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedPair, setSelectedPair] = useState<typeof PAIRS[number]>('SOL/USDC');

  useEffect(() => {
    const fetchStats = async () => {
      try {
        setError(null);
        const response = await fetch(`${serverUrl}/stats`);
        if (!response.ok) throw new Error('Failed to fetch');
        const data = await response.json();
        setStats({ ...data.stats, updatedAt: Date.now() });
      } catch (err) {
        setError('Connection failed');
      } finally {
        setLoading(false);
      }
    };

    fetchStats();
    const interval = setInterval(fetchStats, 5000);
    return () => clearInterval(interval);
  }, [serverUrl]);

  const formatMev = (mev: string) => (parseFloat(mev) / 1e9).toFixed(6);

  return (
    <div className="h-full flex flex-col">
      {/* Header */}
      <div className="h-8 bg-t-panel border-b border-t-border px-3 flex items-center gap-3 relative">
        <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-t-blue/10 to-transparent" />
        <span className="text-2xs font-medium text-t-text-secondary uppercase tracking-wide">Pool Data</span>
        <div className="flex-1" />
        {/* Pair selector */}
        <div className="flex gap-px">
          {PAIRS.map((pair) => (
            <button
              key={pair}
              onClick={() => setSelectedPair(pair)}
              className={`px-2 py-0.5 text-2xs transition-all duration-150 ${
                selectedPair === pair
                  ? 'bg-t-blue text-white shadow-[0_0_10px_rgba(59,130,246,0.3)]'
                  : 'bg-t-hover text-t-text-secondary hover:text-t-text'
              }`}
            >
              {pair}
            </button>
          ))}
        </div>
      </div>

      {/* Stats Table */}
      <div className="border-b border-t-border">
        <table className="w-full text-2xs">
          <tbody>
            <tr className="border-b border-t-border">
              <td className="px-3 py-2.5 text-t-text-muted">PENDING</td>
              <td className="px-3 py-2.5 text-right">
                <span className="font-mono text-t-yellow text-glow-yellow">
                  {loading ? '--' : stats?.pendingOrders || 0}
                </span>
              </td>
              <td className="px-3 py-2.5 text-t-text-muted">MATCHED</td>
              <td className="px-3 py-2.5 text-right">
                <span className="font-mono text-t-green text-glow-green">
                  {loading ? '--' : stats?.totalMatched || 0}
                </span>
              </td>
            </tr>
            <tr>
              <td className="px-3 py-2.5 text-t-text-muted">SETTLED</td>
              <td className="px-3 py-2.5 text-right">
                <span className="font-mono text-t-blue text-glow-blue">
                  {loading ? '--' : stats?.totalSettled || 0}
                </span>
              </td>
              <td className="px-3 py-2.5 text-t-text-muted">MEV SAVED</td>
              <td className="px-3 py-2.5 text-right">
                <span className="font-mono text-t-green text-glow-green">
                  {loading ? '--' : stats ? `${formatMev(stats.mevCaptured)} SOL` : '0'}
                </span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      {/* Error */}
      {error && (
        <div className="px-3 py-1 bg-t-red/5 border-b border-t-red/20 text-2xs text-t-red">
          {error}
        </div>
      )}

      {/* Activity Chart Area */}
      <div className="flex-1 p-3 flex flex-col min-h-[200px]">
        <div className="flex items-center gap-4 mb-2 text-2xs">
          <span className="text-t-text-muted">ACTIVITY</span>
          <div className="flex items-center gap-1">
            <span className="w-2 h-2 bg-t-green/50 shadow-[0_0_4px_rgba(0,212,170,0.5)]" />
            <span className="text-t-text-muted">Match</span>
          </div>
          <div className="flex items-center gap-1">
            <span className="w-2 h-2 bg-t-blue/50 shadow-[0_0_4px_rgba(59,130,246,0.5)]" />
            <span className="text-t-text-muted">Settle</span>
          </div>
        </div>

        {/* Activity bar visualization */}
        <div className="flex-1 bg-t-input border border-t-border flex items-end gap-px p-2 relative overflow-hidden" style={{ minHeight: '150px' }}>
          {/* Subtle scan line effect */}
          <div className="absolute inset-0 pointer-events-none opacity-10">
            <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-t-green to-transparent animate-pulse" />
          </div>

          {(() => {
            // Calculate max activity for normalization
            const maxActivity = activityBuckets
              ? Math.max(1, ...activityBuckets.map(b => b.matches + b.settlements))
              : 1;

            // Use activity buckets if available, otherwise show empty bars
            const buckets = activityBuckets || Array.from({ length: 24 }, () => ({ matches: 0, settlements: 0 }));

            return buckets.map((bucket, i) => {
              // Normalize heights: scale to max 80px, min 5px if any activity
              const matchHeight = bucket.matches > 0
                ? Math.max(5, (bucket.matches / maxActivity) * 80)
                : 0;
              const settleHeight = bucket.settlements > 0
                ? Math.max(5, (bucket.settlements / maxActivity) * 80)
                : 0;

              return (
                <div key={i} className="flex-1 flex flex-col justify-end gap-px" style={{ height: '100%' }}>
                  <div
                    className="bg-t-green/60 transition-all duration-300 w-full"
                    style={{
                      height: `${matchHeight}px`,
                      boxShadow: matchHeight > 40 ? '0 0 8px rgba(0, 212, 170, 0.4)' : 'none'
                    }}
                  />
                  <div
                    className="bg-t-blue/60 transition-all duration-300 w-full"
                    style={{
                      height: `${settleHeight}px`,
                      boxShadow: settleHeight > 40 ? '0 0 8px rgba(59, 130, 246, 0.4)' : 'none'
                    }}
                  />
                </div>
              );
            });
          })()}
        </div>
      </div>

      {/* Footer */}
      <div className="h-6 bg-t-panel border-t border-t-border px-3 flex items-center text-2xs text-t-text-muted relative">
        <div className="absolute bottom-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-t-blue/10 to-transparent" />
        <span className="t-encrypted">
          <svg className="w-2.5 h-2.5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
          </svg>
          ENCRYPTED
        </span>
        <span className="mx-2 text-t-border-strong">•</span>
        <span>Prices hidden</span>
        <div className="flex-1" />
        <span className="font-mono">
          {stats ? new Date(stats.updatedAt).toLocaleTimeString() : '--:--:--'}
        </span>
        {stats?.uptime && (
          <>
            <span className="mx-2 text-t-border-strong">•</span>
            <span className="text-t-green">UP {Math.floor(stats.uptime / 60)}m</span>
          </>
        )}
      </div>
    </div>
  );
}
