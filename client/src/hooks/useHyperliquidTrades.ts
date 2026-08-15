import { useEffect, useState, useRef } from 'react';
import { fetchRecentTrades, getHyperliquidWs, type TradeResponse } from '../services/hyperliquid';

export interface Trade {
  time: number;
  price: number;
  size: number;
  side: 'buy' | 'sell';
  hash: string;
}

function parseTrade(raw: TradeResponse): Trade {
  return {
    time: raw.time,
    price: parseFloat(raw.px),
    size: parseFloat(raw.sz),
    side: raw.side === 'B' ? 'buy' : 'sell',
    hash: raw.hash,
  };
}

export function useHyperliquidTrades(coin: string, maxTrades = 50) {
  const [trades, setTrades] = useState<Trade[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const coinRef = useRef(coin);
  coinRef.current = coin;

  // Initial REST fetch
  useEffect(() => {
    let cancelled = false;

    async function load() {
      try {
        const raw = await fetchRecentTrades(coin);
        if (!cancelled) {
          setTrades(raw.slice(0, maxTrades).map(parseTrade));
          setLoading(false);
          setError(null);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to load trades');
          setLoading(false);
        }
      }
    }

    load();

    return () => { cancelled = true; };
  }, [coin, maxTrades]);

  // WebSocket for live trades
  useEffect(() => {
    const ws = getHyperliquidWs();

    const handleUpdate = (data: unknown) => {
      const newTrades = data as TradeResponse[];
      if (!Array.isArray(newTrades)) return;

      const parsed = newTrades
        .filter(t => t.coin === coinRef.current)
        .map(parseTrade);

      if (parsed.length > 0) {
        setTrades(prev => [...parsed, ...prev].slice(0, maxTrades));
        setLoading(false);
      }
    };

    ws.subscribe('trades', coin, handleUpdate);

    return () => {
      ws.unsubscribe('trades', coin);
    };
  }, [coin, maxTrades]);

  return { trades, loading, error };
}
