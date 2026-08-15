import { useState, useMemo } from 'react';
import { useHyperliquidBook } from '../hooks/useHyperliquidBook';
import { useHyperliquidTrades } from '../hooks/useHyperliquidTrades';

interface OrderbookProps {
  pair: string;
  currentPrice: number | null;
  serverUrl: string;
}

type ViewMode = 'book' | 'trades';

function coinFromPair(pair: string): string {
  return pair.split('/')[0];
}

function formatPrice(price: number): string {
  if (price >= 1000) return price.toFixed(2);
  if (price >= 100) return price.toFixed(3);
  if (price >= 1) return price.toFixed(4);
  return price.toFixed(6);
}

export function EncryptedOrderbook({ pair, currentPrice }: OrderbookProps) {
  const [viewMode, setViewMode] = useState<ViewMode>('book');
  const [precision, setPrecision] = useState('0.01');

  const coin = useMemo(() => coinFromPair(pair), [pair]);
  const { bids, asks, maxTotal, midPrice, spread, spreadPct, loading: bookLoading } = useHyperliquidBook(coin);
  const { trades, loading: tradesLoading } = useHyperliquidTrades(coin, 30);

  // Asks reversed so lowest price is at bottom (closest to spread)
  const displayAsks = useMemo(() => [...asks].reverse(), [asks]);

  const displayPrice = midPrice ?? currentPrice;

  return (
    <div className="h-full flex flex-col glass">
      {/* Header */}
      <div className="h-6 flex items-center justify-between px-1.5 border-b border-t-glass-border">
        <div className="flex items-center gap-1.5">
          <button
            onClick={() => setViewMode('book')}
            className={`text-2xs font-medium transition-colors ${
              viewMode === 'book' ? 'text-t-text' : 'text-t-text-muted hover:text-t-text'
            }`}
          >
            Book
          </button>
          <button
            onClick={() => setViewMode('trades')}
            className={`text-2xs font-medium transition-colors ${
              viewMode === 'trades' ? 'text-t-text' : 'text-t-text-muted hover:text-t-text'
            }`}
          >
            Trades
          </button>
        </div>

        <select
          value={precision}
          onChange={(e) => setPrecision(e.target.value)}
          className="text-2xs bg-transparent border-none text-t-text-muted focus:outline-none cursor-pointer"
        >
          <option value="0.01">0.01</option>
          <option value="0.1">0.1</option>
          <option value="1">1</option>
        </select>
      </div>

      {viewMode === 'book' ? (
        <>
          {/* Column Headers */}
          <div className="h-4 flex items-center px-1.5 text-2xs text-t-text-muted">
            <span className="flex-1">Price</span>
            <span className="w-14 text-right">Size</span>
            <span className="w-14 text-right">Total</span>
          </div>

          {/* Asks — shrink to content, capped at 50% so bids always visible */}
          <div className="overflow-hidden flex flex-col justify-end" style={{ maxHeight: '50%' }}>
            {bookLoading && asks.length === 0 ? (
              <div className="flex items-center justify-center py-4 text-2xs text-t-text-muted">Loading...</div>
            ) : (
              displayAsks.map((level, i) => (
                <div
                  key={`ask-${i}`}
                  tabIndex={0}
                  role="button"
                  className="relative h-[18px] flex items-center px-1.5 text-2xs hover:bg-white/[0.02] focus-visible:bg-white/[0.02] cursor-pointer"
                >
                  <div
                    className="absolute right-0 top-0 bottom-0 bg-t-red/10"
                    style={{ width: `${(level.total / maxTotal) * 100}%` }}
                  />
                  <span className="flex-1 font-mono text-t-red relative z-10">{formatPrice(level.price)}</span>
                  <span className="w-14 text-right font-mono text-t-text-secondary relative z-10">{level.size.toFixed(2)}</span>
                  <span className="w-14 text-right font-mono text-t-text-muted relative z-10">{level.total.toFixed(0)}</span>
                </div>
              ))
            )}
          </div>

          {/* Spread / Current Price */}
          <div className="h-7 flex items-center justify-between px-1.5 bg-t-surface/60 border-y border-t-glass-border">
            <span className="text-sm font-mono font-semibold text-t-text">
              {displayPrice ? formatPrice(displayPrice) : '—'}
            </span>
            <span className="text-2xs text-t-text-muted font-mono">
              {spread.toFixed(2)} <span className="text-t-text-muted/60">({spreadPct.toFixed(3)}%)</span>
            </span>
          </div>

          {/* Bids */}
          <div className="flex-1 overflow-hidden">
            {bids.map((level, i) => (
              <div
                key={`bid-${i}`}
                tabIndex={0}
                role="button"
                className="relative h-[18px] flex items-center px-1.5 text-2xs hover:bg-white/[0.02] focus-visible:bg-white/[0.02] cursor-pointer"
              >
                <div
                  className="absolute right-0 top-0 bottom-0 bg-t-green/10"
                  style={{ width: `${(level.total / maxTotal) * 100}%` }}
                />
                <span className="flex-1 font-mono text-t-green relative z-10">{formatPrice(level.price)}</span>
                <span className="w-14 text-right font-mono text-t-text-secondary relative z-10">{level.size.toFixed(2)}</span>
                <span className="w-14 text-right font-mono text-t-text-muted relative z-10">{level.total.toFixed(0)}</span>
              </div>
            ))}
          </div>
        </>
      ) : (
        <div className="flex-1 overflow-auto">
          <div className="h-4 flex items-center px-1.5 text-2xs text-t-text-muted">
            <span className="w-12">Time</span>
            <span className="flex-1">Price</span>
            <span className="w-14 text-right">Size</span>
          </div>
          {tradesLoading && trades.length === 0 ? (
            <div className="flex items-center justify-center h-20 text-2xs text-t-text-muted">Loading...</div>
          ) : (
            trades.map((trade, i) => {
              const time = new Date(trade.time);
              return (
                <div key={trade.hash || i} tabIndex={0} className="h-[18px] flex items-center px-1.5 text-2xs hover:bg-white/[0.02] focus-visible:bg-white/[0.02]">
                  <span className="w-12 text-t-text-muted font-mono">
                    {time.toLocaleTimeString('en-US', { hour12: false }).slice(0, 8)}
                  </span>
                  <span className={`flex-1 font-mono ${trade.side === 'buy' ? 'text-t-green' : 'text-t-red'}`}>
                    {formatPrice(trade.price)}
                  </span>
                  <span className="w-14 text-right font-mono text-t-text-secondary">
                    {trade.size.toFixed(2)}
                  </span>
                </div>
              );
            })
          )}
        </div>
      )}
    </div>
  );
}
