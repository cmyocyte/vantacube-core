import { useState } from 'react';

interface MEVStats {
  totalSaved: number;
  tradesProtected: number;
  avgSavingsPerTrade: number;
  lastSaved: number;
  publicDexComparison: {
    avgSlippage: number;
    avgMEVLoss: number;
  };
}

interface MEVSavingsDashboardProps {
  compact?: boolean;
}

export function MEVSavingsDashboard({ compact = false }: MEVSavingsDashboardProps) {
  const [stats] = useState<MEVStats>({
    totalSaved: 0,
    tradesProtected: 0,
    avgSavingsPerTrade: 0,
    lastSaved: 0,
    publicDexComparison: {
      avgSlippage: 0.45,
      avgMEVLoss: 0.12,
    },
  });

  if (compact) {
    return (
      <div className="flex items-center gap-3 px-3 py-2 bg-t-surface rounded border border-t-border">
        <div className="w-8 h-8 rounded bg-t-accent/10 flex items-center justify-center">
          <svg className="w-4 h-4 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
          </svg>
        </div>
        <div>
          <div className="text-2xs text-t-text-muted">MEV Saved</div>
          <div className="text-sm font-mono text-t-accent">{stats.totalSaved.toFixed(4)} SOL</div>
        </div>
        <div className="h-6 w-px bg-t-border" />
        <div>
          <div className="text-2xs text-t-text-muted">Trades Protected</div>
          <div className="text-sm font-mono text-t-text">{stats.tradesProtected}</div>
        </div>
      </div>
    );
  }

  return (
    <div className="bg-t-panel rounded border border-t-border">
      {/* Header */}
      <div className="px-4 py-3 border-b border-t-border">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <svg className="w-4 h-4 text-t-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
            </svg>
            <span className="text-sm font-medium text-t-text">MEV Protection</span>
          </div>
          <span className="px-2 py-0.5 text-2xs bg-t-green/10 text-t-green rounded">ACTIVE</span>
        </div>
      </div>

      {stats.tradesProtected === 0 ? (
        <div className="p-6 text-center">
          <p className="text-sm text-t-text-muted">No protected trades yet</p>
          <p className="text-2xs text-t-text-muted mt-1">MEV savings will appear here after your first encrypted trade</p>
        </div>
      ) : (
        <>
          {/* Main Stats */}
          <div className="p-4 grid grid-cols-2 gap-4">
            <div className="p-3 bg-t-surface rounded border border-t-border">
              <div className="text-2xs text-t-text-muted mb-1">Total MEV Saved</div>
              <div className="text-xl font-mono font-medium text-t-accent">
                {stats.totalSaved.toFixed(4)}
                <span className="text-sm ml-1">SOL</span>
              </div>
              <div className="text-2xs text-t-green mt-1">
                ≈ ${(stats.totalSaved * 105).toFixed(2)} USD
              </div>
            </div>

            <div className="p-3 bg-t-surface rounded border border-t-border">
              <div className="text-2xs text-t-text-muted mb-1">Trades Protected</div>
              <div className="text-xl font-mono font-medium text-t-text">
                {stats.tradesProtected}
              </div>
              <div className="text-2xs text-t-text-muted mt-1">
                Avg: {stats.avgSavingsPerTrade.toFixed(4)} SOL/trade
              </div>
            </div>
          </div>

          {/* Last Trade */}
          <div className="px-4 pb-4">
            <div className="flex items-center justify-between text-xs">
              <span className="text-t-text-muted">Last trade saved:</span>
              <span className="font-mono text-t-accent">{stats.lastSaved.toFixed(4)} SOL</span>
            </div>
          </div>
        </>
      )}

      {/* Comparison — always shown (educational) */}
      <div className="px-4 pb-4">
        <div className="p-3 bg-t-surface rounded border border-t-border">
          <div className="text-2xs text-t-text-muted mb-3">vs Public DEX (typical losses)</div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs text-t-text-secondary">Avg Slippage Loss</span>
              <div className="flex items-center gap-2">
                <span className="text-xs font-mono text-t-red line-through">
                  {stats.publicDexComparison.avgSlippage.toFixed(2)}%
                </span>
                <span className="text-xs font-mono text-t-green">0.00%</span>
              </div>
            </div>

            <div className="flex items-center justify-between">
              <span className="text-xs text-t-text-secondary">Avg MEV Extraction</span>
              <div className="flex items-center gap-2">
                <span className="text-xs font-mono text-t-red line-through">
                  {stats.publicDexComparison.avgMEVLoss.toFixed(2)}%
                </span>
                <span className="text-xs font-mono text-t-green">0.00%</span>
              </div>
            </div>

            <div className="pt-2 mt-2 border-t border-t-border flex items-center justify-between">
              <span className="text-xs text-t-text">Your Advantage</span>
              <span className="text-xs font-mono font-medium text-t-accent">
                +{(stats.publicDexComparison.avgSlippage + stats.publicDexComparison.avgMEVLoss).toFixed(2)}% saved
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
