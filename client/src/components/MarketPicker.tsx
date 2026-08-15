import { useState, useMemo, useEffect, useRef, useCallback } from 'react';
import type { UniverseAsset } from '../hooks/useHyperliquidUniverse';

interface MarketPickerProps {
  isOpen: boolean;
  onClose: () => void;
  onSelectCoin: (coin: string) => void;
  currentCoin: string;
  assets: UniverseAsset[];
  loading: boolean;
}

type SortField = 'volume' | 'change' | 'name' | 'price';

function formatPrice(px: number): string {
  if (px >= 10000) return px.toFixed(1);
  if (px >= 100) return px.toFixed(2);
  if (px >= 1) return px.toFixed(3);
  if (px >= 0.01) return px.toFixed(4);
  return px.toFixed(6);
}

function formatVolume(v: number): string {
  if (v >= 1_000_000_000) return `$${(v / 1_000_000_000).toFixed(1)}B`;
  if (v >= 1_000_000) return `$${(v / 1_000_000).toFixed(1)}M`;
  if (v >= 1_000) return `$${(v / 1_000).toFixed(1)}K`;
  return `$${v.toFixed(0)}`;
}

export function MarketPicker({ isOpen, onClose, onSelectCoin, currentCoin, assets, loading }: MarketPickerProps) {
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState<SortField>('volume');
  const [sortAsc, setSortAsc] = useState(false);
  const [highlightIndex, setHighlightIndex] = useState(-1);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  // Auto-focus search on open
  useEffect(() => {
    if (isOpen) {
      setSearch('');
      setTimeout(() => inputRef.current?.focus(), 50);
    }
  }, [isOpen]);

  const filtered = useMemo(() => {
    let list = assets;
    if (search.trim()) {
      const q = search.trim().toUpperCase();
      list = list.filter(a => a.coin.toUpperCase().includes(q));
    }
    return [...list].sort((a, b) => {
      const dir = sortAsc ? 1 : -1;
      switch (sortBy) {
        case 'volume': return dir * (a.volume24h - b.volume24h);
        case 'change': return dir * (a.change24h - b.change24h);
        case 'name': return dir * a.coin.localeCompare(b.coin);
        case 'price': return dir * (a.markPx - b.markPx);
      }
    });
  }, [assets, search, sortBy, sortAsc]);

  // Keyboard navigation: Escape, ArrowUp/Down, Enter
  const handleKeyDown = useCallback((e: KeyboardEvent) => {
    if (e.key === 'Escape') { onClose(); return; }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setHighlightIndex(prev => Math.min(prev + 1, filtered.length - 1));
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      setHighlightIndex(prev => Math.max(prev - 1, 0));
    }
    if (e.key === 'Enter' && highlightIndex >= 0 && highlightIndex < filtered.length) {
      onSelectCoin(filtered[highlightIndex].coin);
    }
  }, [onClose, filtered, highlightIndex, onSelectCoin]);

  useEffect(() => {
    if (!isOpen) return;
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, handleKeyDown]);

  // Scroll highlighted item into view
  useEffect(() => {
    if (highlightIndex < 0 || !listRef.current) return;
    const items = listRef.current.querySelectorAll('[data-market-item]');
    items[highlightIndex]?.scrollIntoView({ block: 'nearest' });
  }, [highlightIndex]);

  const handleSort = (field: SortField) => {
    if (sortBy === field) {
      setSortAsc(prev => !prev);
    } else {
      setSortBy(field);
      setSortAsc(false);
    }
  };

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 bg-black/90 flex items-center justify-center z-50 modal-overlay"
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div
        className="bg-t-panel border border-t-border w-full max-w-lg rounded-lg overflow-hidden flex flex-col modal-content"
        style={{ maxHeight: '70vh' }}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="h-12 bg-t-bg border-b border-t-border px-4 flex items-center justify-between flex-shrink-0">
          <span className="text-sm font-medium text-t-text">Select Market</span>
          <button onClick={onClose} className="text-t-text-muted hover:text-t-text transition-colors">
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* Search */}
        <div className="px-4 py-3 border-b border-t-border flex-shrink-0">
          <input
            ref={inputRef}
            type="text"
            value={search}
            onChange={(e) => { setSearch(e.target.value); setHighlightIndex(-1); }}
            placeholder="Search markets..."
            className="w-full bg-t-bg border border-t-border rounded px-3 py-1.5 text-sm text-t-text placeholder-t-text-muted focus:outline-none focus:border-t-accent/50"
          />
        </div>

        {/* Column headers */}
        <div className="h-8 flex items-center px-4 text-2xs text-t-text-muted border-b border-t-border flex-shrink-0">
          <button onClick={() => handleSort('name')} className="w-24 text-left hover:text-t-text transition-colors">
            Market {sortBy === 'name' && (sortAsc ? '\u2191' : '\u2193')}
          </button>
          <button onClick={() => handleSort('price')} className="w-24 text-right hover:text-t-text transition-colors">
            Price {sortBy === 'price' && (sortAsc ? '\u2191' : '\u2193')}
          </button>
          <button onClick={() => handleSort('change')} className="w-20 text-right hover:text-t-text transition-colors">
            24h % {sortBy === 'change' && (sortAsc ? '\u2191' : '\u2193')}
          </button>
          <button onClick={() => handleSort('volume')} className="flex-1 text-right hover:text-t-text transition-colors">
            Volume {sortBy === 'volume' && (sortAsc ? '\u2191' : '\u2193')}
          </button>
        </div>

        {/* Asset list */}
        <div ref={listRef} className="flex-1 overflow-y-auto min-h-0">
          {loading && assets.length === 0 ? (
            <div className="flex items-center justify-center h-32 text-sm text-t-text-muted">
              Loading markets...
            </div>
          ) : filtered.length === 0 ? (
            <div className="flex items-center justify-center h-32 text-sm text-t-text-muted">
              No markets found
            </div>
          ) : (
            filtered.map((asset, i) => {
              const isCurrent = asset.coin === currentCoin;
              const isHighlighted = i === highlightIndex;
              return (
                <button
                  key={asset.coin}
                  data-market-item
                  onClick={() => onSelectCoin(asset.coin)}
                  className={`w-full flex items-center px-4 py-2 text-left hover:bg-t-glass-hover transition-colors ${
                    isHighlighted ? 'bg-t-accent/10' : ''
                  } ${isCurrent ? 'bg-t-accent/5 border-l-2 border-t-accent' : 'border-l-2 border-transparent'}`}
                >
                  <div className="w-24 flex items-center gap-1.5">
                    <span className={`text-xs font-medium ${isCurrent ? 'text-t-accent' : 'text-t-text'}`}>
                      {asset.coin}
                    </span>
                    <span className="text-2xs text-t-text-muted/50">/USDC</span>
                  </div>
                  <span className="w-24 text-right text-xs font-mono text-t-text-secondary">
                    {formatPrice(asset.markPx)}
                  </span>
                  <span className={`w-20 text-right text-xs font-mono ${
                    asset.change24h >= 0 ? 'text-t-green' : 'text-t-red'
                  }`}>
                    {asset.change24h >= 0 ? '+' : ''}{asset.change24h.toFixed(2)}%
                  </span>
                  <span className="flex-1 text-right text-xs font-mono text-t-text-muted">
                    {formatVolume(asset.volume24h)}
                  </span>
                </button>
              );
            })
          )}
        </div>

        {/* Footer */}
        <div className="h-8 flex items-center justify-between px-4 text-2xs text-t-text-muted border-t border-t-border flex-shrink-0">
          <span>{filtered.length} markets</span>
          <span>Powered by Hyperliquid</span>
        </div>
      </div>
    </div>
  );
}
