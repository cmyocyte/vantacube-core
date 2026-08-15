import { useState, useEffect } from 'react';

interface OrderBookProps {
  serverUrl: string;
}

interface PoolStats {
  pendingOrders: number;
  totalMatched: number;
  totalSettled: number;
  mevCaptured: string;
  uptime: number;
  updatedAt: number;
}

export function OrderBook({ serverUrl }: OrderBookProps) {
  const [stats, setStats] = useState<PoolStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedPair, setSelectedPair] = useState({ input: 'SOL', output: 'USDC' });

  useEffect(() => {
    const fetchStats = async () => {
      try {
        setError(null);
        const response = await fetch(`${serverUrl}/stats`);
        if (!response.ok) {
          throw new Error(`Failed to fetch stats: ${response.statusText}`);
        }
        const data = await response.json();
        setStats({
          ...data.stats,
          updatedAt: Date.now(),
        });
      } catch (err) {
        console.error('Failed to fetch orderbook stats:', err);
        setError(err instanceof Error ? err.message : 'Failed to connect to server');
        // Keep showing previous data if available
      } finally {
        setLoading(false);
      }
    };

    fetchStats();
    const interval = setInterval(fetchStats, 5000);
    return () => clearInterval(interval);
  }, [serverUrl]);

  if (loading && !stats) {
    return (
      <div className="text-center text-gray-400 py-8">
        Loading...
      </div>
    );
  }

  // Format MEV captured (convert from lamports-like to human readable)
  const formatMev = (mev: string) => {
    const value = parseFloat(mev) / 1e9;
    return value.toFixed(4);
  };

  return (
    <div className="space-y-4">
      {/* Error Banner */}
      {error && (
        <div className="bg-red-900/50 border border-red-700 text-red-200 text-sm rounded p-2">
          {error}
        </div>
      )}

      {/* Pair Selector */}
      <div className="flex gap-2 text-sm">
        {['SOL/USDC', 'SOL/USDT', 'USDC/USDT'].map((pair) => {
          const [input, output] = pair.split('/');
          const isActive = selectedPair.input === input && selectedPair.output === output;
          return (
            <button
              key={pair}
              onClick={() => setSelectedPair({ input, output })}
              className={`px-3 py-1 rounded ${
                isActive ? 'bg-blue-600' : 'bg-gray-700 hover:bg-gray-600'
              }`}
            >
              {pair}
            </button>
          );
        })}
      </div>

      {/* Pool Statistics */}
      <div className="bg-gray-700 rounded p-4">
        <div className="text-sm text-gray-400 mb-3">
          Pool Statistics
        </div>

        <div className="grid grid-cols-2 gap-4">
          {/* Pending Orders */}
          <div>
            <div className="text-yellow-400 text-lg font-bold">
              {stats?.pendingOrders || 0}
            </div>
            <div className="text-xs text-gray-400">Pending Orders</div>
          </div>

          {/* Total Matched */}
          <div>
            <div className="text-t-green text-lg font-bold">
              {stats?.totalMatched || 0}
            </div>
            <div className="text-xs text-gray-400">Total Matched</div>
          </div>

          {/* Total Settled */}
          <div>
            <div className="text-blue-400 text-lg font-bold">
              {stats?.totalSettled || 0}
            </div>
            <div className="text-xs text-gray-400">Total Settled</div>
          </div>

          {/* MEV Captured */}
          <div>
            <div className="text-purple-400 text-lg font-bold">
              {stats ? formatMev(stats.mevCaptured) : '0'} SOL
            </div>
            <div className="text-xs text-gray-400">MEV Captured</div>
          </div>
        </div>
      </div>

      {/* Privacy Notice */}
      <div className="text-xs text-gray-500 bg-gray-700/50 rounded p-3">
        <strong>Privacy-preserving orderbook:</strong> Individual order prices and
        amounts are encrypted. Only aggregate statistics are shown.
      </div>

      {/* Activity Indicator */}
      <div className="h-24 flex items-end justify-center gap-1">
        {Array.from({ length: 20 }).map((_, i) => {
          const height = stats ?
            Math.min(100, Math.max(10, (stats.pendingOrders + stats.totalMatched) * 2 + Math.random() * 30)) :
            10 + Math.random() * 20;
          return (
            <div
              key={`bar-${i}`}
              className={`w-2 rounded-t ${i < 10 ? 'bg-green-600' : 'bg-blue-600'} opacity-70`}
              style={{ height: `${height}%` }}
            />
          );
        })}
      </div>
      <div className="flex justify-between text-xs text-gray-500">
        <span>Matching Activity</span>
        <span>Settlement Activity</span>
      </div>

      {/* Last Update */}
      <div className="text-xs text-gray-500 text-right">
        Last updated: {stats ? new Date(stats.updatedAt).toLocaleTimeString() : '-'}
        {stats?.uptime && ` • Server uptime: ${Math.floor(stats.uptime / 60)}m`}
      </div>
    </div>
  );
}
