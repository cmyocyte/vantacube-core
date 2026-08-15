import { useMemo } from 'react';
import { useHyperliquidPrice } from '../hooks/useHyperliquidPrice';

type ChartInterval = '1m' | '5m' | '15m' | '1h' | '4h' | '1d';

interface MarketStatsProps {
  pair: string;
  onPairClick?: () => void;
  maxLeverage?: number;
  chartInterval?: ChartInterval;
  onIntervalChange?: (interval: ChartInterval) => void;
}

function coinFromPair(pair: string): string {
  return pair.split('/')[0];
}

export function MarketStats({ pair, onPairClick, maxLeverage = 20, chartInterval = '1h', onIntervalChange }: MarketStatsProps) {
  const coin = useMemo(() => coinFromPair(pair), [pair]);
  const { data } = useHyperliquidPrice(coin);

  const formatPrice = (price: number) => {
    if (price >= 1000) return price.toFixed(2);
    if (price >= 1) return price.toFixed(4);
    return price.toFixed(6);
  };

  const formatVolume = (volume: number) => {
    if (volume >= 1e9) return `$${(volume / 1e9).toFixed(1)}B`;
    if (volume >= 1e6) return `$${(volume / 1e6).toFixed(1)}M`;
    if (volume >= 1e3) return `$${(volume / 1e3).toFixed(1)}K`;
    return `$${volume.toFixed(0)}`;
  };

  const formatOI = (oi: number, price: number) => {
    const notional = oi * price;
    return formatVolume(notional);
  };

  const formatFunding = (rate: number) => {
    const pct = (rate * 100).toFixed(4);
    return `${pct}%`;
  };

  return (
    <div className="h-8 glass-subtle flex items-center px-3 border-b border-t-glass-border">
      {/* Pair */}
      <div className="flex items-center gap-2">
        <button
          onClick={onPairClick}
          className="flex items-center gap-1 text-xs font-semibold text-t-text hover:text-t-accent transition-colors"
        >
          {pair}
          <svg className="w-3 h-3 text-t-text-muted" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
          </svg>
        </button>
        <span className="px-1 py-0.5 text-2xs font-medium bg-t-accent/15 text-t-accent rounded">{maxLeverage}x</span>
      </div>

      <div className="w-px h-4 bg-t-border mx-3" />

      {/* Stats Row */}
      <div className="flex items-center gap-4 text-2xs">
        <div className="flex items-center gap-1">
          <span className="text-t-text-muted" title="Mark Price">Mark</span>
          <span className={`font-mono text-t-text ${!data ? 'animate-pulse' : ''}`}>{data ? formatPrice(data.markPrice) : '--'}</span>
        </div>

        <div className="flex items-center gap-1">
          <span className="text-t-text-muted" title="Oracle Price">Oracle</span>
          <span className={`font-mono text-t-text-secondary ${!data ? 'animate-pulse' : ''}`}>{data ? formatPrice(data.oraclePrice) : '--'}</span>
        </div>

        <div className="flex items-center gap-1">
          <span className="text-t-text-muted" title="24-Hour Change">24h</span>
          <span className={`font-mono ${!data ? 'text-t-text-muted animate-pulse' : data.change24h >= 0 ? 'text-t-green' : 'text-t-red'}`}>
            {data ? `${data.change24h >= 0 ? '+' : ''}${data.change24h.toFixed(2)}%` : '--'}
          </span>
        </div>

        <div className="flex items-center gap-1">
          <span className="text-t-text-muted" title="24-Hour Volume">Vol</span>
          <span className={`font-mono text-t-text ${!data ? 'animate-pulse' : ''}`}>{data ? formatVolume(data.volume24h) : '--'}</span>
        </div>

        <div className="flex items-center gap-1">
          <span className="text-t-text-muted" title="Open Interest">OI</span>
          <span className={`font-mono text-t-text ${!data ? 'animate-pulse' : ''}`}>{data ? formatOI(data.openInterest, data.markPrice) : '--'}</span>
        </div>

        <div className="flex items-center gap-1">
          <span className="text-t-text-muted" title="Funding Rate (8h)">Fund</span>
          <span className={`font-mono ${!data ? 'text-t-text-muted animate-pulse' : data.funding >= 0 ? 'text-t-green' : 'text-t-red'}`}>
            {data ? formatFunding(data.funding) : '--'}
          </span>
        </div>
      </div>

      <div className="w-px h-4 bg-t-border mx-3" />

      {/* Interval Pills */}
      <div className="flex items-center gap-0.5">
        {(['1m', '5m', '15m', '1h', '4h', '1d'] as const).map((int) => (
          <button
            key={int}
            onClick={() => onIntervalChange?.(int)}
            className={`px-1.5 py-0.5 text-2xs font-medium rounded transition-colors ${
              chartInterval === int
                ? 'bg-t-accent/20 text-t-accent'
                : 'text-t-text-muted hover:text-t-text hover:bg-t-surface/50'
            }`}
          >
            {int}
          </button>
        ))}
      </div>

      <div className="flex-1" />

      {/* High / Low */}
      <div className="flex items-center gap-3 text-2xs">
        <span className="text-t-text-muted" title="24-Hour High">H <span className={`font-mono text-t-text ${!data ? 'animate-pulse' : ''}`}>{data ? formatPrice(data.high24h) : '--'}</span></span>
        <span className="text-t-text-muted" title="24-Hour Low">L <span className={`font-mono text-t-text ${!data ? 'animate-pulse' : ''}`}>{data ? formatPrice(data.low24h) : '--'}</span></span>
      </div>
    </div>
  );
}
