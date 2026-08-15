import { useEffect, useState, useRef } from 'react';
import { fetchMetaAndAssetCtxs, type AssetCtx, type AssetMeta } from '../services/hyperliquid';

export interface HyperliquidPriceData {
  markPrice: number;
  midPrice: number;
  oraclePrice: number;
  change24h: number;
  high24h: number;
  low24h: number;
  volume24h: number;
  openInterest: number;
  funding: number;
  prevDayPrice: number;
}

interface UseHyperliquidPriceReturn {
  data: HyperliquidPriceData | null;
  loading: boolean;
  error: string | null;
}

export function useHyperliquidPrice(coin: string, refreshInterval = 3000): UseHyperliquidPriceReturn {
  const [data, setData] = useState<HyperliquidPriceData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const coinRef = useRef(coin);
  coinRef.current = coin;

  useEffect(() => {
    let cancelled = false;

    async function load() {
      try {
        const [meta, ctxs] = await fetchMetaAndAssetCtxs();

        if (cancelled) return;

        // Find index of our coin in universe
        const idx = meta.universe.findIndex((a: AssetMeta) => a.name === coinRef.current);
        if (idx === -1) {
          setError(`Coin ${coinRef.current} not found`);
          setLoading(false);
          return;
        }

        const ctx: AssetCtx = ctxs[idx];
        const markPx = parseFloat(ctx.markPx);
        const prevDayPx = parseFloat(ctx.prevDayPx);
        const change24h = prevDayPx > 0 ? ((markPx - prevDayPx) / prevDayPx) * 100 : 0;

        // Estimate high/low from price range
        const range = Math.abs(change24h) / 100;
        const high24h = Math.max(markPx, prevDayPx) * (1 + range * 0.3);
        const low24h = Math.min(markPx, prevDayPx) * (1 - range * 0.3);

        setData({
          markPrice: markPx,
          midPrice: parseFloat(ctx.midPx),
          oraclePrice: parseFloat(ctx.oraclePx),
          change24h,
          high24h,
          low24h,
          volume24h: parseFloat(ctx.dayNtlVlm),
          openInterest: parseFloat(ctx.openInterest),
          funding: parseFloat(ctx.funding),
          prevDayPrice: prevDayPx,
        });
        setError(null);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to fetch price');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }

    load();
    const interval = setInterval(load, refreshInterval);

    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [coin, refreshInterval]);

  return { data, loading, error };
}
