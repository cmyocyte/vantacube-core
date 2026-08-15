import { useEffect, useState, useMemo } from 'react';
import { fetchMetaAndAssetCtxs } from '../services/hyperliquid';
import { isSettleable } from '../config/wagmi';

export interface UniverseAsset {
  coin: string;
  szDecimals: number;
  maxLeverage: number;
  markPx: number;
  prevDayPx: number;
  change24h: number;
  volume24h: number;
  openInterest: number;
  funding: number;
  isSettleable: boolean;
}

export interface UseHyperliquidUniverseReturn {
  assets: UniverseAsset[];
  assetMap: Map<string, UniverseAsset>;
  topAssets: UniverseAsset[];
  loading: boolean;
  error: string | null;
}

export function useHyperliquidUniverse(refreshInterval = 5000): UseHyperliquidUniverseReturn {
  const [assets, setAssets] = useState<UniverseAsset[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    async function load() {
      try {
        const [meta, ctxs] = await fetchMetaAndAssetCtxs();
        if (cancelled) return;

        const parsed: UniverseAsset[] = meta.universe.map((m, i) => {
          const ctx = ctxs[i];
          const markPx = parseFloat(ctx.markPx);
          const prevDayPx = parseFloat(ctx.prevDayPx);
          const change24h = prevDayPx > 0 ? ((markPx - prevDayPx) / prevDayPx) * 100 : 0;

          return {
            coin: m.name,
            szDecimals: m.szDecimals,
            maxLeverage: m.maxLeverage,
            markPx,
            prevDayPx,
            change24h,
            volume24h: parseFloat(ctx.dayNtlVlm),
            openInterest: parseFloat(ctx.openInterest),
            funding: parseFloat(ctx.funding),
            isSettleable: isSettleable(m.name),
          };
        });

        parsed.sort((a, b) => b.volume24h - a.volume24h);
        setAssets(parsed);
        setError(null);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to fetch universe');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }

    load();
    const interval = setInterval(load, refreshInterval);
    return () => { cancelled = true; clearInterval(interval); };
  }, [refreshInterval]);

  const assetMap = useMemo(() => {
    const map = new Map<string, UniverseAsset>();
    for (const a of assets) map.set(a.coin, a);
    return map;
  }, [assets]);

  const topAssets = useMemo(() => assets.slice(0, 10), [assets]);

  return { assets, assetMap, topAssets, loading, error };
}
