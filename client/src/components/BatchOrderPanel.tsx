import { useState, useMemo } from 'react';
import type { BatchStats } from '../hooks/useBatchStats';

export interface RecentTrade {
  id: string;
  type: 'match' | 'settle';
  pair: string;
  time: number;
  amount?: string;
  price?: string;
  txHash?: string;
}

interface BatchOrderPanelProps {
  pair: string;
  currentPrice: number | null;
  batchStats: BatchStats | null;
  recentTrades?: RecentTrade[];
  coprocessorConnected: boolean;
}

type ViewMode = 'depth' | 'trades' | 'info';

function formatPrice(price: number): string {
  if (price >= 1000) return price.toFixed(2);
  if (price >= 100) return price.toFixed(3);
  if (price >= 1) return price.toFixed(4);
  return price.toFixed(6);
}

function formatUptime(seconds: number): string {
  if (seconds < 60) return `${Math.floor(seconds)}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
  return `${Math.floor(seconds / 86400)}d`;
}

const DEPTH_BARS = 7;

export function BatchOrderPanel({ pair: _pair, currentPrice, batchStats, recentTrades = [], coprocessorConnected }: BatchOrderPanelProps) {
  const [viewMode, setViewMode] = useState<ViewMode>('depth');

  const pending = batchStats?.pendingOrders ?? 0;
  const justCleared = batchStats?.justCleared ?? false;
  const lastMatchCount = batchStats?.lastBatchMatchCount ?? 0;

  // Generate density bars — proportional to pending orders, decaying away from center
  const densityBars = useMemo(() => {
    const maxPending = 30; // visual cap for bar scaling
    const fillRatio = Math.min(1, pending / maxPending);
    const bars: { side: 'bid' | 'ask'; index: number; density: number }[] = [];

    for (let i = 0; i < DEPTH_BARS; i++) {
      // Density decays away from center price
      const decay = 1 - (i / DEPTH_BARS) * 0.7;
      const density = fillRatio * decay;
      bars.push({ side: 'bid', index: i, density });
      bars.push({ side: 'ask', index: i, density });
    }
    return bars;
  }, [pending]);

  const bidBars = densityBars.filter(b => b.side === 'bid');
  const askBars = densityBars.filter(b => b.side === 'ask');

  return (
    <div className="h-full flex flex-col glass">
      {/* Header — tabs */}
      <div className="h-6 flex items-center justify-between px-1.5 border-b border-t-glass-border">
        <div className="flex items-center gap-1.5">
          {(['depth', 'trades', 'info'] as const).map(tab => (
            <button
              key={tab}
              onClick={() => setViewMode(tab)}
              className={`text-2xs font-medium transition-colors ${
                viewMode === tab ? 'text-t-text' : 'text-t-text-muted hover:text-t-text'
              }`}
            >
              {tab.charAt(0).toUpperCase() + tab.slice(1)}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-1">
          <span className={`w-1.5 h-1.5 rounded-full ${coprocessorConnected ? 'bg-t-green' : 'bg-t-red/60'}`} />
          <span className="text-2xs text-t-text-muted">FHE</span>
        </div>
      </div>

      {viewMode === 'depth' ? (
        <>
          {/* Ask-side density bars (top half) */}
          <div className="flex-1 flex flex-col px-1.5 py-1 overflow-hidden">
            {[...askBars].reverse().map((bar, i) => (
              <div
                key={`ask-${i}`}
                className="relative flex-1 flex items-center"
              >
                <div
                  className={`absolute right-0 top-0 bottom-0 bg-t-red/15 transition-all duration-500 ${
                    justCleared ? 'opacity-30' : ''
                  }`}
                  style={{ width: `${bar.density * 100}%` }}
                />
                <div className="flex-1 relative z-10">
                  {/* Subtle density dots */}
                  <div className="flex items-center gap-0.5 ml-1">
                    {Array.from({ length: Math.max(1, Math.round(bar.density * 5)) }).map((_, j) => (
                      <div
                        key={j}
                        className="w-1 h-1 rounded-full bg-t-red/40"
                      />
                    ))}
                  </div>
                </div>
                <span className="text-2xs font-mono text-t-text-muted/40 relative z-10 w-10 text-right">
                  {currentPrice ? formatPrice(currentPrice * (1 + (DEPTH_BARS - i) * 0.005)) : ''}
                </span>
              </div>
            ))}
          </div>

          {/* Center — current price + last batch info */}
          <div className={`h-8 flex items-center justify-between px-1.5 border-y border-t-glass-border transition-colors duration-300 ${
            justCleared ? 'bg-t-accent/10' : 'bg-t-surface/60'
          }`}>
            <span className="text-sm font-mono font-semibold text-t-text">
              {currentPrice ? formatPrice(currentPrice) : '--'}
            </span>
            <span className="text-2xs text-t-text-muted">
              {justCleared ? (
                <span className="text-t-accent">Batch cleared</span>
              ) : lastMatchCount > 0 ? (
                <>Last batch: {lastMatchCount} fill{lastMatchCount !== 1 ? 's' : ''}</>
              ) : (
                'Awaiting batch'
              )}
            </span>
          </div>

          {/* Bid-side density bars (bottom half) */}
          <div className="flex-1 flex flex-col px-1.5 py-1 overflow-hidden">
            {bidBars.map((bar, i) => (
              <div
                key={`bid-${i}`}
                className="relative flex-1 flex items-center"
              >
                <div
                  className={`absolute right-0 top-0 bottom-0 bg-t-green/15 transition-all duration-500 ${
                    justCleared ? 'opacity-30' : ''
                  }`}
                  style={{ width: `${bar.density * 100}%` }}
                />
                <div className="flex-1 relative z-10">
                  <div className="flex items-center gap-0.5 ml-1">
                    {Array.from({ length: Math.max(1, Math.round(bar.density * 5)) }).map((_, j) => (
                      <div
                        key={j}
                        className="w-1 h-1 rounded-full bg-t-green/40"
                      />
                    ))}
                  </div>
                </div>
                <span className="text-2xs font-mono text-t-text-muted/40 relative z-10 w-10 text-right">
                  {currentPrice ? formatPrice(currentPrice * (1 - (i + 1) * 0.005)) : ''}
                </span>
              </div>
            ))}
          </div>

          {/* Footer — pending orders + encryption status */}
          <div className="h-7 flex items-center justify-between px-1.5 border-t border-t-glass-border">
            <div className="flex items-center gap-1.5">
              <span className="text-2xs font-mono text-t-accent">{pending}</span>
              <span className="text-2xs text-t-text-muted">orders pending</span>
            </div>
            <div className="flex items-center gap-1">
              <svg className="w-2.5 h-2.5 text-t-text-muted/50" fill="currentColor" viewBox="0 0 20 20">
                <path fillRule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clipRule="evenodd" />
              </svg>
              <span className="text-2xs text-t-text-muted/50">Encrypted</span>
            </div>
          </div>
        </>
      ) : viewMode === 'trades' ? (
        <div className="flex-1 overflow-auto">
          {/* Column headers */}
          <div className="h-4 flex items-center px-1.5 text-2xs text-t-text-muted sticky top-0 bg-t-panel">
            <span className="w-14">Time</span>
            <span className="flex-1">Type</span>
            <span className="w-16 text-right">Volume</span>
          </div>

          {recentTrades.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-32 text-center px-4">
              <svg className="w-5 h-5 text-t-text-muted/30 mb-2" fill="currentColor" viewBox="0 0 20 20">
                <path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm1-12a1 1 0 10-2 0v4a1 1 0 00.293.707l2.828 2.829a1 1 0 101.415-1.415L11 9.586V6z" clipRule="evenodd" />
              </svg>
              <span className="text-2xs text-t-text-muted">Waiting for matches...</span>
              <span className="text-2xs text-t-text-muted/50 mt-0.5">Trades appear after batch clearing</span>
            </div>
          ) : (
            recentTrades.map((trade) => {
              const time = new Date(trade.time);
              const isMatch = trade.type === 'match';
              return (
                <div key={trade.id} className="h-[18px] flex items-center px-1.5 text-2xs hover:bg-white/[0.02]">
                  <span className="w-14 text-t-text-muted font-mono">
                    {time.toLocaleTimeString('en-US', { hour12: false }).slice(0, 8)}
                  </span>
                  <span className={`flex-1 ${isMatch ? 'text-t-green' : 'text-t-accent'}`}>
                    {isMatch ? 'MATCH' : 'SETTLE'}
                  </span>
                  <span className="w-16 text-right font-mono text-t-text-secondary">
                    {trade.amount || '--'}
                  </span>
                </div>
              );
            })
          )}
        </div>
      ) : (
        /* Info tab */
        <div className="flex-1 overflow-auto p-2 space-y-2">
          <InfoRow label="Mode" value="FHE Batch Clearing" />
          <InfoRow
            label="FHE Coprocessor"
            value={coprocessorConnected ? 'Connected' : 'Offline'}
            valueClass={coprocessorConnected ? 'text-t-green' : 'text-t-red'}
          />
          <InfoRow label="Pending Orders" value={String(pending)} />
          <InfoRow label="Total Matched" value={String(batchStats?.totalMatched ?? 0)} />
          <InfoRow label="Total Settled" value={String(batchStats?.totalSettled ?? 0)} />
          <InfoRow
            label="Batch Interval"
            value={batchStats?.batchIntervalMs ? `~${(batchStats.batchIntervalMs / 1000).toFixed(0)}s` : '--'}
          />
          <InfoRow
            label="Last Batch"
            value={batchStats?.lastBatchAt ? new Date(batchStats.lastBatchAt).toLocaleTimeString() : 'None'}
          />
          <InfoRow
            label="Server Uptime"
            value={batchStats?.uptime ? formatUptime(batchStats.uptime) : '--'}
          />
          <div className="pt-2 border-t border-t-glass-border">
            <div className="text-2xs text-t-text-muted/50 leading-relaxed">
              Orders are encrypted client-side with BFV homomorphic encryption before submission.
              The matching engine clears batches on encrypted data — individual order prices and
              amounts are never visible to the server.
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function InfoRow({ label, value, valueClass }: { label: string; value: string; valueClass?: string }) {
  return (
    <div className="flex items-center justify-between">
      <span className="text-2xs text-t-text-muted">{label}</span>
      <span className={`text-2xs font-mono ${valueClass || 'text-t-text'}`}>{value}</span>
    </div>
  );
}
