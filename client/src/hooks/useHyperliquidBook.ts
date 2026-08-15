import { useEffect, useState, useRef } from 'react';
import { fetchL2Book, getHyperliquidWs, type L2BookResponse, type L2Level } from '../services/hyperliquid';

export interface BookLevel {
  price: number;
  size: number;
  total: number;
  orders: number;
}

interface UseHyperliquidBookReturn {
  bids: BookLevel[];
  asks: BookLevel[];
  maxTotal: number;
  midPrice: number | null;
  spread: number;
  spreadPct: number;
  loading: boolean;
  error: string | null;
}

function parseLevel(raw: L2Level): { price: number; size: number; orders: number } {
  return {
    price: parseFloat(raw.px),
    size: parseFloat(raw.sz),
    orders: raw.n,
  };
}

function buildLevels(rawLevels: L2Level[], maxLevels: number): BookLevel[] {
  const levels: BookLevel[] = [];
  let total = 0;
  const slice = rawLevels.slice(0, maxLevels);

  for (const raw of slice) {
    const { price, size, orders } = parseLevel(raw);
    total += size;
    levels.push({
      price,
      size: Math.round(size * 10000) / 10000,
      total: Math.round(total * 10000) / 10000,
      orders,
    });
  }

  return levels;
}

export function useHyperliquidBook(coin: string, maxLevels = 15): UseHyperliquidBookReturn {
  const [data, setData] = useState<L2BookResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const coinRef = useRef(coin);
  coinRef.current = coin;

  // Initial REST fetch
  useEffect(() => {
    let cancelled = false;

    async function load() {
      try {
        setLoading(true);
        setError(null);
        const book = await fetchL2Book(coin);
        if (!cancelled) {
          setData(book);
          setLoading(false);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to load orderbook');
          setLoading(false);
        }
      }
    }

    load();

    // Poll every 2s as fallback
    const interval = setInterval(load, 2000);

    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [coin]);

  // WebSocket subscription for real-time updates
  useEffect(() => {
    const ws = getHyperliquidWs();

    const handleUpdate = (update: unknown) => {
      const bookUpdate = update as L2BookResponse;
      if (bookUpdate.coin === coinRef.current) {
        setData(bookUpdate);
        setLoading(false);
        setError(null);
      }
    };

    ws.subscribe('l2Book', coin, handleUpdate);

    return () => {
      ws.unsubscribe('l2Book', coin);
    };
  }, [coin]);

  // Derive computed values
  const bids = data ? buildLevels(data.levels[0], maxLevels) : [];
  const asks = data ? buildLevels(data.levels[1], maxLevels) : [];

  const allTotals = [...bids.map(l => l.total), ...asks.map(l => l.total)];
  const maxTotal = Math.max(...allTotals, 1);

  const bestBid = bids[0]?.price ?? 0;
  const bestAsk = asks[0]?.price ?? 0;
  const midPrice = bestBid && bestAsk ? (bestBid + bestAsk) / 2 : null;
  const spread = bestAsk - bestBid;
  const spreadPct = midPrice ? (spread / midPrice) * 100 : 0;

  return { bids, asks, maxTotal, midPrice, spread, spreadPct, loading, error };
}
