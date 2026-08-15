import type { UniverseAsset } from '../hooks/useHyperliquidUniverse';

interface TickerBarProps {
  topAssets: UniverseAsset[];
  onSelectCoin: (coin: string) => void;
  currentCoin: string;
  loading: boolean;
}

function formatTickerPrice(price: number): string {
  if (price >= 1000) return price.toFixed(1);
  if (price >= 1) return price.toFixed(2);
  return price.toFixed(4);
}

export function TickerBar({ topAssets, onSelectCoin, currentCoin, loading }: TickerBarProps) {
  return (
    <div className="h-6 flex items-center px-2 overflow-x-auto scrollbar-hide border-b border-t-glass-border bg-t-bg/50 relative">
      <div className="flex items-center">
        {loading && topAssets.length === 0 ? (
          Array.from({ length: 10 }).map((_, i) => (
            <div key={i} className="flex items-center gap-1 px-2 py-0.5">
              <div className="w-8 h-3 bg-t-surface/50 rounded animate-pulse" />
              <div className="w-10 h-3 bg-t-surface/50 rounded animate-pulse" />
            </div>
          ))
        ) : (
          topAssets.map((asset, i) => {
            const isCurrent = asset.coin === currentCoin;
            return (
              <button
                key={asset.coin}
                onClick={() => onSelectCoin(asset.coin)}
                className={`flex items-center gap-1 px-2 py-0.5 rounded hover:bg-t-glass-hover transition-all group ${
                  isCurrent ? 'bg-t-accent/5' : ''
                }`}
              >
                <span className={`text-2xs font-medium transition-colors ${
                  isCurrent ? 'text-t-accent' : 'text-t-text-muted group-hover:text-t-text-secondary'
                }`}>
                  {asset.coin}
                </span>
                <span className="text-2xs font-mono text-t-text-secondary">
                  {formatTickerPrice(asset.markPx)}
                </span>
                <span className={`text-2xs font-mono ${asset.change24h >= 0 ? 'text-t-green' : 'text-t-red'}`}>
                  {asset.change24h >= 0 ? '+' : ''}{asset.change24h.toFixed(2)}%
                </span>
                {i < topAssets.length - 1 && (
                  <span className="text-t-border ml-1">&middot;</span>
                )}
              </button>
            );
          })
        )}
      </div>
      <div className="absolute right-0 top-0 bottom-0 w-8 bg-gradient-to-l from-t-bg to-transparent pointer-events-none" />
    </div>
  );
}
